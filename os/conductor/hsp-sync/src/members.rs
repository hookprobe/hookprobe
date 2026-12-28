// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Who holds the namespace key: the roster and the key envelopes of `hsp_client::keys`, kept on the node as
//! two objects of the namespace that only members can write a valid version of.
//!
//! - **`enrol`** (the first device, once): it signs itself onto a new roster, draws the recovery key, names
//!   it, and wraps the namespace key to both. The recovery key is returned to be shown once.
//! - **`request`** (a new device): it draws its own keys and shows its public keys and their fingerprint.
//! - **`admit`** (an enrolled device): it reads and checks the roster, adds the new device and wraps the
//!   namespace key to it.
//! - **`join`** (the new device): it reads and checks the roster, finds itself on it, opens its envelope and
//!   writes the namespace key into its state. From then on it pushes and pulls like the first.
//!
//! The node stores both objects as it stores any other and can serve an older version of either. A device
//! that has seen the roster keeps its length and head (`roster` in the state) and refuses a chain that does
//! not pass through them. A device on first contact (`join`) cannot: it checks that the chain is whole, is
//! for the node it paired with, and names itself.
//!
//! - **`revoke`** (a member): it takes a device off the roster and begins a new epoch: a new namespace key
//!   for those who remain, with a link back to the key before. Every later run of the others takes the new
//!   key by itself; the revoked device's next run stops.
//! - **`recover`** (a new device, every other lost): the recovery key the owner typed signs it in and gives it
//!   every epoch's key.
//! - **Checkpoints:** a run that stored signs the newest root generation it saw; `check` says when a member
//!   signed a newer one than the node answers.
//!
//! - **`new-recovery`** (a member): a new recovery key is named and a new epoch begun, so the old one reads
//!   nothing stored from then on.
//!
//! - **`repair`** (a member): the roster from this device's copy, every link and the newest key's envelopes
//!   are put back after a device with a session wrote over them.
//!
//! Not here: a separate owner, revoking the device's session at the node, a platform
//! key store.

use super::{again, ask, hex, index_why, keys, newest_key, open_index, refresh, replace, save_index, save_keys, unhex32, Config, EPOCHS_MAX, ROOM};
use hsp_client::keys::{anchor, binding, checkpoint, link, recovery_from_text, ANCHOR, BINDING, CHECKPOINT, LINK};
use hsp_client::seal::Key;
use std::collections::BTreeMap;
use hsp_client::index::Index;
use hsp_client::keys::{envelope, fingerprint, recovery_text, Entry, Keys, Kind, Public, Roster, ENTRY, ENVELOPE};
use hsp_client::{code, Client, Download, Got, Sent, Source, Upload, BLOCK};
use hsp_measure::{why, Shell, MSG_MAX};
use htp_noise::entropy::EntropySource;
use std::io::Write;
use std::path::Path;

/// Object numbers from here up are the shell's own records, not files.
pub const RESERVED: u32 = hsp_client::LINK_FIRST;
/// The roster: its entries one after another.
pub const ROSTER: u32 = u32::MAX - 1;
/// The envelopes of the namespace keys, one after another.
pub const KEYRING: u32 = u32::MAX - 2;
/// The links from each epoch's key to the one before, one after another.
pub const LINKS: u32 = u32::MAX - 3;
/// What each member last signed that it saw, one checkpoint a member.
pub const CHECKPOINTS: u32 = u32::MAX - 4;
/// The recovery key's own record of where the roster stood when the key was made (`ANCHOR` bytes each;
/// `docs/storage/recovery-key-binds-roster.md`). `recover` with the key alone reads it.
pub const ANCHORS: u32 = u32::MAX - 5;
/// The object that holds a device's own statement of the number the node knows it by (`BINDING` bytes):
/// what `REMOVE_DEVICE` names when a member revokes it. One object a device, and the node lets a device
/// write only its own, naming itself (`hsp_core::LINK_FIRST`).
pub fn link_object(number: u64) -> u32 {
    hsp_client::LINK_FIRST | (number & 0xFFFF) as u32
}

/// How often a run tries again when other devices store at the same moment.
pub(crate) const RACES: u32 = 16;

struct Raw<'a>(&'a [u8]);

impl Source for Raw<'_> {
    fn blocks(&self, _: u16) -> u32 {
        (self.0.len() / BLOCK) as u32
    }

    fn read(&mut self, _: u16, at: u32, out: &mut [u8]) {
        let from = at as usize * BLOCK;
        match self.0.get(from..from + out.len()) {
            Some(part) => out.copy_from_slice(part),
            None => out.fill(0),
        }
    }
}

/// Store `bytes` as the next generation of the record `object`: one chunk, its length in the manifest. The
/// record is not sealed: what is in it is signed, or sealed to its reader, by itself.
fn put(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>, object: u32, bytes: &[u8]) -> Result<(), String> {
    match put_over(shell, cfg, client, index, object, bytes)? {
        true => Ok(()),
        false => Err("the record is not stored: another device stored it at the same moment. Run again".into()),
    }
}

/// The same; `false`: another device stored a newer generation than the index knows, and nothing is changed.
fn put_over(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>, object: u32, bytes: &[u8]) -> Result<bool, String> {
    let mut padded = bytes.to_vec();
    padded.resize(bytes.len().div_ceil(BLOCK).max(1) * BLOCK, 0);
    let manifest = u32::try_from(bytes.len()).map_err(|_| "a record too long")?.to_be_bytes();
    let (mut msg, mut bulk, mut hashes) = (vec![0u8; MSG_MAX], vec![0u8; cfg.window as usize * BLOCK], vec![[0u8; 32]; 1]);
    let mut upload = Upload::new(*client, object, index.floor(object), cfg.window, &manifest, &mut hashes);
    let mut tries = 0;
    let generation = loop {
        let s = match upload.next(&mut Raw(&padded), &mut msg, &mut bulk) {
            Ok(s) => s,
            Err(e) => {
                *client = upload.client();
                return if matches!(e, hsp_client::Error::Refused(code::CONFLICT, _)) { Ok(false) } else { Err(why("the record is not stored", e)) };
            }
        };
        let (message, _) = ask(shell, &msg[..s.msg], &bulk[..s.bulk])?;
        match upload.answer(&shell.answer[..message]) {
            Ok(Sent::Done { generation }) => break generation,
            Ok(Sent::More) => {}
            Err(e) if again(&e, &mut tries) => {}
            Err(e) => {
                tries += 1;
                if tries > 100 {
                    return Err(why("the record is not stored", e));
                }
            }
        }
    };
    let root = upload.root();
    *client = upload.client();
    // A generation the node made up is not taken into the index: this device would hold every honest answer
    // for older from then on.
    if generation != index.floor(object).saturating_add(1) {
        return Err(format!("the record is not stored as asked: the node answers generation {generation}, and {} was sent", index.floor(object).saturating_add(1)));
    }
    index.hold(object, generation).map_err(index_why)?;
    if let Some(root) = root {
        index.see(root).map_err(index_why)?;
    }
    save_index(cfg, index)?;
    Ok(true)
}

/// The record `object` as the node holds it now, at no older a generation than the index knows. `None`: the
/// index knows no such object, or the node holds it no longer.
fn get(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>, object: u32) -> Result<Option<Vec<u8>>, String> {
    let held = index.floor(object);
    if held == 0 {
        return Ok(None);
    }
    // Stored again by another device between its record and its bytes: read from the start, a bounded number of times.
    for _ in 0..RACES {
        if let Some(read) = get_once(shell, cfg, client, held, object)? {
            return Ok(read);
        }
    }
    Err("the record is not read: another device keeps storing it. Run again".into())
}

/// One reading of the record; `None`: it changed under it.
#[allow(clippy::type_complexity)]
fn get_once(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, held: u64, object: u32) -> Result<Option<Option<Vec<u8>>>, String> {
    let mut msg = vec![0u8; MSG_MAX];
    let mut download = Download::new(*client, object, cfg.window).at_least(held);
    let (mut len, mut bytes, mut tries) = (None, vec![], 0);
    while let Some(s) = download.next(&mut msg).map_err(|e| why("the record is not read", e))? {
        let (message, total) = ask(shell, &msg[..s.msg], &[])?;
        let (answer, data) = shell.answer[..total].split_at(message);
        let got = download.answer(answer, data);
        *client = download.client();
        match got {
            Ok(Got::Info { manifest, .. }) => len = Some(u32::from_be_bytes(manifest.try_into().map_err(|_| "the record's manifest is not a length")?) as usize),
            Ok(Got::Part { .. }) => bytes.extend_from_slice(data),
            Err(e) if again(&e, &mut tries) => {}
            // Deleted since: any device with a session can. Nothing was read, and each caller says what that means.
            Err(hsp_client::Error::Refused(hsp_client::code::NOT_FOUND, _)) if len.is_none() => return Ok(Some(None)),
            Err(hsp_client::Error::Changed) => return Ok(None),
            Err(e) => return Err(why("the record is not read", e)),
        }
    }
    *client = download.client();
    let len = len.filter(|l| *l <= bytes.len()).ok_or("the record is shorter than its manifest says")?;
    bytes.truncate(len);
    Ok(Some(Some(bytes)))
}

/// This device's keys, from the state's `device` file.
fn device(state: &Path) -> Result<Keys, String> {
    let path = state.join("device");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e} (run `hsp-sync init` or `request` once)", path.display()))?;
    let mut secret = unhex32(&text).ok_or_else(|| format!("{}: not 64 hex digits", path.display()))?;
    let keys = Keys::device(&secret);
    secret.fill(0);
    Ok(keys)
}

/// Draw this device's keys into the state folder, if it has none.
pub(crate) fn draw_device(state: &Path, entropy: &mut dyn EntropySource) -> Result<(), String> {
    let path = state.join("device");
    if path.exists() {
        return Ok(());
    }
    let secret = entropy.fill_32().map_err(|_| "no random numbers")?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(format!("{}\n", hex(&secret)).as_bytes()).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

/// The roster's length and head as this state last saw them.
fn known(state: &Path) -> Option<(u32, [u8; 32])> {
    let text = std::fs::read_to_string(state.join("roster")).ok()?;
    let mut f = text.trim().split('\t');
    Some((f.next()?.parse().ok()?, unhex32(f.next()?)?))
}

/// The generations of the roster and of the envelopes when this state last read both: nothing is fetched
/// again while the index holds the same.
fn read_at(state: &Path) -> Option<(u64, u64)> {
    let text = std::fs::read_to_string(state.join("roster")).ok()?;
    let mut f = text.trim().split('\t').skip(2);
    Some((f.next()?.parse().ok()?, f.next()?.parse().ok()?))
}

fn save_known(state: &Path, roster: &Roster, chain: &[u8], index: &Index<'_>) -> Result<(), String> {
    // The chain itself is kept too: any device with a session can overwrite the node's, and `repair` puts
    // it back from here.
    replace(&state.join("chain"), chain)?;
    let (len, head) = roster.head();
    replace(&state.join("roster"), format!("{len}\t{}\t{}\t{}\n", hex(&head), index.floor(ROSTER), index.floor(KEYRING)).as_bytes())
}

/// The envelopes among `ring` that are whole and say they are envelopes. A device with a session can write
/// anything there; what is not an envelope is dropped before one is added, so that the next is found.
fn whole(ring: Vec<u8>) -> Vec<u8> {
    ring.as_chunks::<ENVELOPE>().0.iter().filter(|e| envelope::of(e.as_slice()).is_some()).flatten().copied().collect()
}

/// Every link this device can make: from each epoch it holds to the one before. Made again from the keys each
/// time and not added to what the node holds, so links another device removed come back.
fn links_of(cfg: &Config<'_>, held: &BTreeMap<u32, Key>) -> Vec<u8> {
    let mut links = vec![];
    for (epoch, older) in held {
        if let Some(newer) = held.get(&(epoch + 1)) {
            links.extend_from_slice(&link::seal(cfg.namespace, *epoch, older, newer));
        }
    }
    links
}

/// Take from the node every key `reader` can come to: the newest envelope a member made for it, then the
/// links back to the epochs before. Returns whether `held` gained a key.
fn take_keys(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>, roster: &Roster, reader: &Keys, held: &mut BTreeMap<u32, Key>) -> Result<bool, String> {
    let before = held.len();
    let ring = get(shell, cfg, client, index, KEYRING)?.unwrap_or_default();
    let mine = reader.public().kex;
    // One that does not open is passed over: the node can add what it likes to the ring, and none of it opens.
    // No epoch is taken above the roster's length: every epoch after the first began with a roster entry, so
    // a member cannot hand out a far epoch that would leave no number for the next revocation.
    let most = roster.head().0;
    // A member can hand out a second key for an epoch. The first one a device opened is kept for now; the
    // other is remembered with who signed it.
    let mut other: BTreeMap<u32, (Key, [u8; 32])> = BTreeMap::new();
    for e in ring.as_chunks::<ENVELOPE>().0.iter().filter(|e| envelope::of(e.as_slice()).is_some_and(|(epoch, to)| to == mine && epoch <= most)) {
        if let Ok((epoch, key)) = envelope::open(roster, reader, e) {
            match held.get(&epoch) {
                None => drop(held.insert(epoch, key)),
                Some(h) if h.expose() == key.expose() => {}
                Some(_) => drop(other.entry(epoch).or_insert((key, core::array::from_fn(|i| e[48 + i])))),
            }
        }
    }
    let Some(newest) = held.keys().next_back().copied() else { return Ok(false) };
    let mut changed = held.len() > before;
    let wanted = (1..newest).any(|e| !held.contains_key(&e)) || other.keys().any(|e| *e < newest);
    if wanted {
        let links = get(shell, cfg, client, index, LINKS)?.unwrap_or_default();
        for epoch in (newest.saturating_sub(EPOCHS_MAX).max(1)..newest).rev() {
            if held.contains_key(&epoch) && !other.contains_key(&epoch) {
                continue;
            }
            let Some(newer) = held.get(&(epoch + 1)) else { break };
            let opened = links.as_chunks::<LINK>().0.iter().find_map(|l| link::open(cfg.namespace, epoch, l, newer).ok());
            match opened {
                // Two keys for an epoch that is over: the one the next epoch's key links back to is kept.
                Some(key) => {
                    changed |= held.get(&epoch).is_none_or(|h| h.expose() != key.expose());
                    held.insert(epoch, key);
                }
                None if held.contains_key(&epoch) => {}
                None => break,
            }
        }
    }
    // Two keys for the newest epoch: nothing says which is the household's. Nothing is stored under either
    // until a member revokes whoever handed out the wrong one, which begins an epoch that links back to one.
    let doubt = cfg.state.join("doubt");
    match other.get(&newest) {
        Some((_, signer)) => {
            let who = roster.members().find(|(m, _)| m.sign == *signer).map(|(m, _)| print(&fingerprint(&m))).unwrap_or_default();
            replace(&doubt, format!("{newest}\t{who}\n").as_bytes())?;
        }
        None => drop(std::fs::remove_file(&doubt)),
    }
    Ok(changed)
}

/// Set while this device was handed two different keys for the newest epoch: the epoch, and the fingerprint
/// of the member whose envelope differs from the key this device took first.
pub(crate) fn doubt(state: &Path) -> Option<(u32, String)> {
    let text = std::fs::read_to_string(state.join("doubt")).ok()?;
    let mut f = text.trim_end().split('\t');
    Some((f.next()?.parse().ok()?, f.next().unwrap_or_default().to_string()))
}

/// Before a run of an enrolled state: read the roster if it changed, and take a newer epoch's key if a member
/// made one. A state that never saw a roster (one device, a copied key) does nothing here.
pub(crate) fn keep_up(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>) -> Result<(), String> {
    let Some(mine) = known(cfg.state) else { return Ok(()) };
    note_bindings(shell, cfg, client, index)?;
    if read_at(cfg.state) == Some((index.floor(ROSTER), index.floor(KEYRING))) {
        // Nothing new is served. That is no proof there is nothing new: see `held_back`.
        return match kept_roster(cfg) {
            Ok(roster) => held_back(cfg, &roster),
            Err(_) => Ok(()),
        };
    }
    let chain = get(shell, cfg, client, index, ROSTER)?.ok_or("the node no longer lists the roster this device saw")?;
    let roster = roster_of(cfg, &chain, Some(mine))?;
    held_back(cfg, &roster)?;
    let me = device(cfg.state)?;
    let mut held = keys(cfg.state)?;
    if !roster.member(&me.public().sign) {
        let newest = held.keys().next_back().copied().unwrap_or(0);
        return Err(format!("this device is on the roster no longer: a member revoked it. It holds the keys up to epoch {newest} and is given no newer one"));
    }
    if take_keys(shell, cfg, client, index, &roster, &me, &mut held)? {
        save_keys(cfg.state, &held)?;
    }
    save_known(cfg.state, &roster, &chain, index)
}

/// The checkpoints the node holds, joined with those this device read before and kept (the state's
/// `marks`): for every member the one that names the newest root generation. Also how many members the node
/// no longer serves as new a checkpoint for as this device read. The node stores what any device with a
/// session writes there, and an old disk holds an old set; without the copy, a device that was once shown
/// that the node is behind would not be shown it again.
fn marks(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>, roster: &Roster) -> Result<(Vec<u8>, usize), String> {
    let theirs = get(shell, cfg, client, index, CHECKPOINTS)?.unwrap_or_default();
    let kept = std::fs::read(cfg.state.join("marks")).unwrap_or_default();
    let read = |all: &[u8]| -> BTreeMap<[u8; 32], (u64, Vec<u8>)> {
        let mut best = BTreeMap::new();
        for c in all.chunks(CHECKPOINT) {
            if let Ok(mark) = checkpoint::read(roster, c) {
                let at = best.entry(mark.signer).or_insert((mark.root_generation, c.to_vec()));
                if mark.root_generation > at.0 {
                    *at = (mark.root_generation, c.to_vec());
                }
            }
        }
        best
    };
    let (mut best, mine) = (read(&theirs), read(&kept));
    let mut withheld = 0;
    for (signer, (generation, bytes)) in mine {
        if best.get(&signer).is_none_or(|t| t.0 < generation) {
            best.insert(signer, (generation, bytes));
            withheld += 1;
        }
    }
    let all: Vec<u8> = best.into_values().flat_map(|(_, bytes)| bytes).collect();
    if all != kept {
        replace(&cfg.state.join("marks"), &all)?;
    }
    Ok((all, withheld))
}

/// After a run that stored: sign what this device has seen and put it in its place among the checkpoints.
/// What other members signed is kept, from the node or from this device's copy, whichever is newer. Devices
/// that store at the same moment write the same record: the later one reads it again and adds itself.
pub(crate) fn mark(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>) -> Result<(), String> {
    if known(cfg.state).is_none() {
        return Ok(());
    }
    for race in 0..RACES {
        if race > 0 {
            pause(cfg, race)?;
            refresh(shell, client, index)?;
            save_index(cfg, index)?;
        }
        if mark_once(shell, cfg, client, index)? {
            return Ok(());
        }
    }
    Err("the files are stored; this device's checkpoint is not: other devices keep storing theirs. The next run that stores writes it".into())
}

fn mark_once(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>) -> Result<bool, String> {
    let (roster, me) = (current(shell, cfg, client, index)?, device(cfg.state)?);
    let (epoch, _) = newest_key(cfg.state)?;
    let signer = me.public().sign;
    let (old, _) = marks(shell, cfg, client, index, &roster)?;
    // Dropped: this device's last. What is no member's is not among them.
    let mut all: Vec<u8> = old.chunks(CHECKPOINT).filter(|c| checkpoint::read(&roster, c).is_ok_and(|c| c.signer != signer)).flatten().copied().collect();
    all.extend_from_slice(&checkpoint::sign(&roster, &me, epoch, index.newest()));
    if !put_over(shell, cfg, client, index, CHECKPOINTS, &all)? {
        return Ok(false);
    }
    replace(&cfg.state.join("marks"), &all)?;
    Ok(true)
}

/// For `check`: the newest root generation a member signed that it saw, if the node answers an older one;
/// and how many members' checkpoints the node no longer serves as new as this device read them.
/// Third, what is wrong with the node's roster, if anything is: the look goes on with this device's copy.
#[allow(clippy::type_complexity)]
pub(crate) fn behind(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>) -> Result<(Option<(u64, u64)>, usize, Option<String>), String> {
    if known(cfg.state).is_none() {
        return Ok((None, 0, None));
    }
    // Every member's number, read while it is there to read: a device that turns later takes its own away.
    note_bindings(shell, cfg, client, index)?;
    let (roster, wrong) = standing(shell, cfg, client, index)?;
    let wrong = match wrong {
        Some(wrong) => Some(wrong),
        None => (newest_of(&keys(cfg.state)?) < roster.epochs()).then(|| "a member was taken off the roster and its new key was not made, or the node holds it back: `repair` makes one".to_string()),
    };
    let (all, withheld) = marks(shell, cfg, client, index, &roster)?;
    // With what other devices handed this one directly ([`take_carried`]): the node never held those, so
    // they do not count as withheld, and a node on an older disk cannot leave them out.
    let carried = std::fs::read(cfg.state.join("carried")).unwrap_or_default();
    let seen = all.chunks(CHECKPOINT).chain(carried.chunks(CHECKPOINT)).filter_map(|c| checkpoint::read(&roster, c).ok()).map(|c| c.root_generation).max().unwrap_or(0);
    Ok(((seen > index.newest()).then_some((seen, index.newest())), withheld, wrong))
}

/// Refuse `roster` if a member signed that it saw a longer one. A checkpoint names the roster's length when
/// it was signed, and the chain only grows, so a chain shorter than a member signed has had entries taken
/// off its end or was never served whole: a revocation may be among them, and a device that goes on would
/// seal under a key the revoked device holds. The checkpoints are the ones this state keeps: read from the
/// node before (`marks`), or handed over by another device (`carried`), which a node cannot leave out.
fn held_back(cfg: &Config<'_>, roster: &Roster) -> Result<(), String> {
    let mut all = std::fs::read(cfg.state.join("marks")).unwrap_or_default();
    all.extend(std::fs::read(cfg.state.join("carried")).unwrap_or_default());
    let signed = all.chunks(CHECKPOINT).filter_map(|c| checkpoint::read(roster, c).ok()).map(|c| c.roster).max().unwrap_or(0);
    let (len, _) = roster.head();
    if signed > len {
        return Err(format!("a member signed that the roster has {signed} entries, and the node serves {len}: it holds back {} (a revocation, perhaps), or the roster was written over. Nothing was stored or fetched. A member that has the whole roster runs `repair`", signed - len));
    }
    Ok(())
}

/// The roster this device last read, from its own copy of the chain: no node is asked.
fn kept_roster(cfg: &Config<'_>) -> Result<Roster, String> {
    let mine = known(cfg.state).ok_or("this device has seen no roster: run `enrol` on the first device, or `join` on this one")?;
    let chain = std::fs::read(cfg.state.join("chain")).map_err(|e| format!("the state's copy of the roster: {e}"))?;
    roster_of(cfg, &chain, Some(mine))
}

/// For every signer the checkpoint in `all` that names the newest root generation, of those `roster` accepts.
fn newest_each(roster: &Roster, all: &[u8]) -> BTreeMap<[u8; 32], (u64, Vec<u8>)> {
    let mut best: BTreeMap<[u8; 32], (u64, Vec<u8>)> = BTreeMap::new();
    for c in all.chunks(CHECKPOINT) {
        if let Ok(mark) = checkpoint::read(roster, c) {
            if best.get(&mark.signer).is_none_or(|b| b.0 < mark.root_generation) {
                best.insert(mark.signer, (mark.root_generation, c.to_vec()));
            }
        }
    }
    best
}

/// How a carried checkpoint is written: this word, then the checkpoint in hex, one a line.
const CARRIED: &str = "HPSC1-";

/// What [`carry`] wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Carried {
    /// The lines to hand to another device.
    pub text: String,
    /// The newest root generation this device has seen from the node, which it signs here.
    pub newest: u64,
    /// Members whose checkpoints are in the text, this device among them.
    pub members: usize,
}

/// What this device knows of the node's state, signed, as text to hand to another device **by a way the
/// node does not control** (a file on a stick, a message): its own checkpoint for the newest root generation
/// it has seen, signed now, and the newest it holds of every other member. No node is asked.
///
/// The checkpoints kept on the node go back with it when the node is put on an older disk. These do not: a
/// device that takes them ([`take_carried`]) is told by its next `check` that the node is behind, also if it
/// never saw the newer state itself. The text holds no key and nothing of any file: root generations, member
/// keys the node knows anyway, signatures.
pub fn carry(cfg: &Config<'_>) -> Result<Carried, String> {
    let (roster, me) = (kept_roster(cfg)?, device(cfg.state)?);
    let signer = me.public().sign;
    if !roster.member(&signer) {
        return Err("this device is not on the roster it last read: it signs nothing".into());
    }
    let mut room = vec![(0u32, 0u64); ROOM];
    let newest = open_index(cfg, &mut room)?.newest();
    let (epoch, _) = newest_key(cfg.state)?;
    let mut held = std::fs::read(cfg.state.join("marks")).unwrap_or_default();
    held.extend(std::fs::read(cfg.state.join("carried")).unwrap_or_default());
    let mut best = newest_each(&roster, &held);
    // This device's own is signed now, for what its index holds: it may have read a newer state since it
    // last stored. Not kept in `marks`, which holds what the node was given.
    best.insert(signer, (newest, checkpoint::sign(&roster, &me, epoch, newest).to_vec()));
    let text: String = best.values().map(|(_, c)| format!("{CARRIED}{}\n", hex(c))).collect();
    Ok(Carried { text, newest, members: best.len() })
}

/// What [`take_carried`] took.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    /// Checkpoints by members of the roster this device last read, newer than what it held of that member.
    pub taken: usize,
    /// Lines that are a checkpoint by a member and tell this device nothing new.
    pub known: usize,
    /// Lines refused: not a checkpoint, another node's or namespace's, or signed by a key that is no member
    /// of the roster this device last read (a device revoked, or one added since: run `check`, then again).
    pub refused: usize,
    /// The newest root generation a member signed, of all this device now holds from other devices.
    pub signed: u64,
    /// The newest root generation this device has itself seen from the node.
    pub seen: u64,
}

/// Take the checkpoints another device wrote with [`carry`]. Each is checked as one read from the node is:
/// signed by a member of the roster this device last read, for this node and namespace. They are kept in the
/// state's `carried`, apart from the ones the node served, and the next `check` compares the node with them:
/// a node that answers an older root generation than a member signed is reported as behind. No node is asked.
///
/// - A member that signs a root generation far ahead makes every device that takes it report the node as
///   behind until that member is revoked. A member can do the same through the node; this adds no new way.
/// - It does not say which files changed, only that the node once showed a member a newer state than it
///   shows now.
pub fn take_carried(cfg: &Config<'_>, text: &str) -> Result<Taken, String> {
    let roster = kept_roster(cfg)?;
    let kept = std::fs::read(cfg.state.join("carried")).unwrap_or_default();
    let mut best = newest_each(&roster, &kept);
    let mut done = Taken::default();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let bytes = line.strip_prefix(CARRIED).filter(|h| h.len() == 2 * CHECKPOINT && h.is_ascii()).and_then(|h| (0..CHECKPOINT).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect::<Option<Vec<u8>>>());
        match bytes.and_then(|b| checkpoint::read(&roster, &b).ok().map(|c| (c, b))) {
            None => done.refused += 1,
            Some((c, b)) => {
                if best.get(&c.signer).is_none_or(|h| h.0 < c.root_generation) {
                    best.insert(c.signer, (c.root_generation, b));
                    done.taken += 1;
                } else {
                    done.known += 1;
                }
            }
        }
    }
    if done.taken + done.known == 0 && done.refused > 0 {
        return Err(format!("none of the {} lines is a checkpoint by a member of the roster this device last read. If the other device was added after this one last ran, run `check` first", done.refused));
    }
    done.signed = best.values().map(|b| b.0).max().unwrap_or(0);
    let all: Vec<u8> = best.into_values().flat_map(|(_, bytes)| bytes).collect();
    if all != kept {
        replace(&cfg.state.join("carried"), &all)?;
    }
    let mut room = vec![(0u32, 0u64); ROOM];
    done.seen = open_index(cfg, &mut room)?.newest();
    Ok(done)
}

/// The roster as the node holds it, checked against what this device saw.
fn current(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>) -> Result<Roster, String> {
    let mine = known(cfg.state).ok_or("this device has seen no roster: run `enrol` on the first device, or `join` on this one")?;
    let chain = get(shell, cfg, client, index, ROSTER)?.ok_or("the node holds no roster")?;
    roster_of(cfg, &chain, Some(mine))
}

/// The roster to name a member by when the node's copy may have been written over: the node's if it is good,
/// or the one this device kept, with what is wrong with the node's. **Only for looking and for putting a
/// device out**: the kept one can be short of entries made since, so nothing is sealed or signed by it.
///
/// A device with a session can write anything over the node's copy, and a member can write an entry that
/// takes this device off it. Neither may keep the owner from seeing that, or from ending that device's access.
fn standing(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>) -> Result<(Roster, Option<String>), String> {
    let wrong = match current(shell, cfg, client, index) {
        Ok(roster) if roster.member(&device(cfg.state)?.public().sign) => return Ok((roster, None)),
        Ok(_) => "this device is on the roster no longer: a member revoked it".to_string(),
        Err(e) => e,
    };
    kept_roster(cfg).map(|roster| (roster, Some(wrong)))
}

/// Read the chain the node holds and check every entry. With `known`, the chain must pass through it.
fn roster_of(cfg: &Config<'_>, chain: &[u8], known: Option<(u32, [u8; 32])>) -> Result<Roster, String> {
    if chain.is_empty() || !chain.len().is_multiple_of(ENTRY) {
        return Err("the roster is not a whole number of entries".into());
    }
    let mut roster = Roster::new(cfg.node, cfg.namespace);
    let mut passed = known.is_none();
    for (n, entry) in chain.chunks(ENTRY).enumerate() {
        roster.take(entry).map_err(|e| format!("roster entry {n} is refused ({e:?}): not written by a member, or not this node's chain"))?;
        passed |= known.is_some_and(|k| roster.passes(&k));
    }
    if !passed {
        let (len, _) = known.unwrap_or_default();
        return Err(format!("the node's roster does not pass through the one this device saw at {len} entries: it was cut short or replaced. Nothing was taken from it"));
    }
    Ok(roster)
}

/// A device's public keys as 128 hex digits, and back.
pub fn public_text(p: &Public) -> String {
    format!("{}{}", hex(&p.sign), hex(&p.kex))
}

fn public_of(text: &str) -> Option<Public> {
    let text = text.trim();
    (text.len() == 128 && text.is_ascii()).then(|| Some(Public { sign: unhex32(&text[..64])?, kex: unhex32(&text[64..])? }))?
}

fn print(f: &[u8]) -> String {
    String::from_utf8_lossy(f).into_owned()
}

/// What `enrol` returns: the recovery key to show once, and this device's fingerprint.
pub struct Enrolled {
    pub recovery: String,
    pub fingerprint: String,
}

/// The first device makes the roster. Refused if the node already holds one.
pub fn enrol(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, entropy: &mut dyn EntropySource) -> Result<Enrolled, String> {
    let ((epoch, namespace_key), me) = (newest_key(cfg.state)?, device(cfg.state)?);
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    if index.floor(ROSTER) != 0 && known(cfg.state).is_none() {
        // An `enrol` cut off after the roster was stored: its recovery key was shown to nobody. The roster is this
        // device's own if it names no other, and a new recovery key takes the place of that one.
        if let Some(chain) = get(shell, cfg, &mut client, &index, ROSTER)? {
            if let Ok(roster) = roster_of(cfg, &chain, None) {
                if roster.members().filter(|m| !m.1).map(|m| m.0).eq([me.public()]) {
                    save_known(cfg.state, &roster, &chain, &index)?;
                    let (recovery, _) = new_recovery(shell, cfg, entropy)?;
                    bind(shell, cfg)?;
                    return Ok(Enrolled { recovery, fingerprint: print(&fingerprint(&me.public())) });
                }
            }
        }
    }
    if index.floor(ROSTER) != 0 || known(cfg.state).is_some() {
        return Err("this namespace has a roster already: a new device is added with `request`, `admit` and `join`. If this device made it and showed no recovery key, `new-recovery` makes one".into());
    }
    let mut secret = entropy.fill_32().map_err(|_| "no random numbers")?;
    let recovery = Keys::recovery(&secret);
    let text = print(&recovery_text(&secret));
    secret.fill(0);

    let mut roster = Roster::new(cfg.node, cfg.namespace);
    let mut chain = vec![];
    for (kind, subject) in [(Kind::Add, me.public()), (Kind::Recovery, recovery.public())] {
        let entry = Entry::sign(&roster, kind, &subject, &me);
        roster.take(&entry).map_err(|e| format!("the new roster refuses its own entry ({e:?})"))?;
        chain.extend_from_slice(&entry);
    }
    let mut ring = vec![];
    for to in [me.public(), recovery.public()] {
        let ephemeral = entropy.fill_32().map_err(|_| "no random numbers")?;
        ring.extend_from_slice(&envelope::seal(&roster, &me, &to, epoch, &namespace_key, &ephemeral).ok_or("the key does not wrap")?);
    }
    // The envelopes first: a roster without them would name members who cannot read.
    put(shell, cfg, &mut client, &mut index, KEYRING, &ring)?;
    put(shell, cfg, &mut client, &mut index, ROSTER, &chain)?;
    save_known(cfg.state, &roster, &chain, &index)?;
    // The recovery key's one signature, made while this device still holds it: where the roster stands.
    // A run that stops before this leaves a key with no record; `new-recovery` makes a key that has one.
    put(shell, cfg, &mut client, &mut index, ANCHORS, &anchor::sign(&roster, &recovery))?;
    bind_with(shell, cfg, &mut client, &mut index, &me)?;
    Ok(Enrolled { recovery: text, fingerprint: print(&fingerprint(&me.public())) })
}

/// A new device draws its keys: its public keys as text, and their fingerprint.
pub fn request(state: &Path, entropy: &mut dyn EntropySource) -> Result<(String, String), String> {
    std::fs::create_dir_all(state).map_err(|e| format!("{}: {e}", state.display()))?;
    if state.join("key").exists() {
        return Err("this state holds a namespace key already: it is enrolled".into());
    }
    draw_device(state, entropy)?;
    let public = device(state)?.public();
    Ok((public_text(&public), print(&fingerprint(&public))))
}

/// An enrolled device adds the device whose public keys are `public`. `shown` is the fingerprint the new
/// device showed, as the person adding it read it there.
pub fn admit(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, public: &str, shown: &str, entropy: &mut dyn EntropySource) -> Result<usize, String> {
    let me = device(cfg.state)?;
    let new = public_of(public).ok_or("--device is the 128 hex digits `hsp-sync request` printed")?;
    if !print(&fingerprint(&new)).eq_ignore_ascii_case(shown.trim()) {
        return Err("the fingerprint is not the one of these keys: not the device you are looking at. Nothing was added".into());
    }
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    let mut added = false;
    for race in 0..RACES {
        pause(cfg, race)?;
        refresh(shell, &mut client, &mut index)?;
        save_index(cfg, &index)?;
        // What another member did since is seen first: the device is given the newest epoch's key.
        keep_up(shell, cfg, &mut client, &mut index)?;
        settled(shell, cfg, &mut client, &mut index)?;
        let (epoch, namespace_key) = newest_key(cfg.state)?;
        let mut ring = whole(get(shell, cfg, &mut client, &index, KEYRING)?.unwrap_or_default());
        // The roster is read after the key: a revocation that came with this key is on it.
        let mut chain = get(shell, cfg, &mut client, &index, ROSTER)?.ok_or("the node holds no roster")?;
        let mut roster = roster_of(cfg, &chain, known(cfg.state))?;
        let given = ring.as_chunks::<ENVELOPE>().0.iter().any(|e| envelope::of(e.as_slice()) == Some((epoch, new.kex)));
        // This run added it, and a member that revoked another meanwhile gave it the new key.
        if given && added && roster.members().any(|m| m == (new, false)) {
            save_known(cfg.state, &roster, &chain, &index)?;
            return Ok(roster.members().filter(|m| !m.1).count());
        }
        // A member with no key of this epoch: its `admit` was cut off, and this one goes on.
        if given || !roster.members().any(|m| m == (new, false)) {
            let entry = Entry::sign(&roster, Kind::Add, &new, &me);
            roster.take(&entry).map_err(|e| format!("the roster refuses the device ({e:?}): it is a member already, this device is one no longer, or there is no room"))?;
            chain.extend_from_slice(&entry);
            if !put_over(shell, cfg, &mut client, &mut index, ROSTER, &chain)? {
                continue;
            }
            added = true;
        }
        let ephemeral = entropy.fill_32().map_err(|_| "no random numbers")?;
        ring.extend_from_slice(&envelope::seal(&roster, &me, &new, epoch, &namespace_key, &ephemeral).ok_or("the key does not wrap to that device's key")?);
        if put_over(shell, cfg, &mut client, &mut index, KEYRING, &ring)? {
            save_known(cfg.state, &roster, &chain, &index)?;
            return Ok(roster.members().filter(|m| !m.1).count());
        }
    }
    Err(BUSY.into())
}

/// A member as `members` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub fingerprint: String,
    pub recovery: bool,
    pub this_device: bool,
    /// The newest root generation it signed that it saw, if it stored anything since it was enrolled.
    pub saw: Option<u64>,
    /// The number the node knows it by, as far as this device has read: what a `revoke` here would ask the
    /// node to remove. `None`: no link read for it, or one that cannot be used (a number two members name),
    /// and for the recovery key, which is no device. A `revoke` would then send the owner to Mission Control.
    pub at_node: Option<u64>,
}

/// The members now. If the node's roster was written over, or takes this device off it, the members as this
/// device last read them: `check` says what is wrong.
pub fn list(shell: &mut Shell<'_, '_>, cfg: &Config<'_>) -> Result<Vec<Listed>, String> {
    let me = device(cfg.state)?.public();
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    let (roster, _) = standing(shell, cfg, &mut client, &index)?;
    let (all, _) = marks(shell, cfg, &mut client, &index, &roster)?;
    let marks: Vec<_> = all.chunks(CHECKPOINT).filter_map(|c| checkpoint::read(&roster, c).ok()).collect();
    note_bindings(shell, cfg, &mut client, &index)?;
    let links = bindings(cfg, &[]);
    Ok(roster
        .members()
        .map(|(m, recovery)| Listed {
            fingerprint: print(&fingerprint(&m)),
            recovery,
            this_device: m == me,
            saw: marks.iter().filter(|c| c.signer == m.sign).map(|c| c.root_generation).max(),
            at_node: if recovery { None } else { numbers(cfg, &roster, &links, &m.sign, None).last().copied() },
        })
        .collect())
}

/// A member takes the device with the fingerprint `shown` off the roster and begins a new epoch: a new
/// namespace key, wrapped to every member that remains, with a link back to the key before. Returns the
/// devices left and the new epoch.
///
/// What it does not do: the revoked device keeps every key and file it had, and the node still serves it
/// until its access is ended there too: [`remove_at_node`] first, or Mission Control. Files stored from now
/// on it cannot read.
pub fn revoke(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, shown: &str, entropy: &mut dyn EntropySource) -> Result<(usize, u32), String> {
    let me = device(cfg.state)?;
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    let named = |p: &Public| print(&fingerprint(p)).eq_ignore_ascii_case(shown.trim());
    for race in 0..RACES {
        pause(cfg, race)?;
        refresh(shell, &mut client, &mut index)?;
        save_index(cfg, &index)?;
        keep_up(shell, cfg, &mut client, &mut index)?;
        let mut chain = get(shell, cfg, &mut client, &index, ROSTER)?.ok_or("the node holds no roster")?;
        let mut roster = roster_of(cfg, &chain, known(cfg.state))?;
        let (epoch, _) = newest_key(cfg.state)?;
        let gone = roster.members().find(|(m, recovery)| !recovery && named(m)).map(|m| m.0);
        let Some(gone) = gone else {
            // Off the roster already, by a run that was cut off or by another member: what is left is the key.
            if !chain.as_chunks::<ENTRY>().0.iter().any(|e| Entry::subject(e).is_some_and(|(kind, p)| kind == Kind::Revoke && named(&p))) {
                return Err("no device on the roster has that fingerprint (`hsp-sync members` lists them)".into());
            }
            let next = wrap_epochs(shell, cfg, &mut client, &mut index, &me, 0, entropy)?;
            return Ok((roster.members().filter(|m| !m.1).count(), next));
        };
        let entry = Entry::sign(&roster, Kind::Revoke, &gone, &me);
        roster.take(&entry).map_err(|e| format!("the roster refuses it ({e:?}): the last device cannot be revoked"))?;
        chain.extend_from_slice(&entry);
        if !roster.member(&me.public().sign) {
            return Err("a device does not revoke itself here: revoke it from another device, so that one holds the new key".into());
        }
        // The roster first: from then on nothing is wrapped to who left, and every device sees that a new
        // key is due ([`Roster::epochs`]). Then the key for the rest.
        if put_over(shell, cfg, &mut client, &mut index, ROSTER, &chain)? {
            let next = wrap_epochs(shell, cfg, &mut client, &mut index, &me, epoch.checked_add(1).ok_or("no epoch is left")?, entropy)?;
            return Ok((roster.members().filter(|m| !m.1).count(), next));
        }
    }
    Err(BUSY.into())
}

/// What the node did when a member asked it to end a device's access ([`remove_at_node`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtNode {
    /// Its sessions are closed and the node has forgotten its key: the number the node knew it by.
    Removed(u64),
    /// The node knows no such device: it was removed before (here, or in Mission Control).
    Gone(u64),
    /// The device never said which number the node knows it by (it joined before `bind`), or what it said
    /// is this device's own number or one another member names too. The node was not asked.
    NoLink,
    /// This node does not take the request from a device.
    Unsupported,
    /// The node does not give this device the owner's right.
    Denied,
}

/// The number the node knows this device by. `None`: a node from before it said.
fn my_number(shell: &mut Shell<'_, '_>, client: &mut Client) -> Result<Option<u64>, String> {
    Ok(super::one(shell, "the node's status is not read", &mut |msg| client.storage_status(msg), &hsp_client::status)?.device)
}

/// The bindings this state has read (its `bindings` file) joined with `more`: every one that is whole and
/// signed, once. A record written over at the node takes nothing from what a device read before.
fn bindings(cfg: &Config<'_>, more: &[u8]) -> Vec<u8> {
    let mut all = vec![];
    let kept = std::fs::read(cfg.state.join("bindings")).unwrap_or_default();
    for b in kept.chunks(BINDING).chain(more.chunks(BINDING)) {
        if binding::read(&cfg.node, cfg.namespace, b).is_ok() && !all.chunks(BINDING).any(|a| a == b) && all.len() < 64 * BINDING {
            all.extend_from_slice(b);
        }
    }
    all
}

/// Read every link object that is new or has changed since this state last read it, and keep what it
/// holds: a device that takes its own link away later (one about to be revoked) is still known by it here.
/// A link that does not read, or is not in its own device's object, is passed over.
fn note_bindings(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>) -> Result<(), String> {
    let path = cfg.state.join("bindings-at");
    let mut seen: BTreeMap<u32, u64> = std::fs::read_to_string(&path).unwrap_or_default().lines().filter_map(|l| l.split_once('\t')).filter_map(|(o, g)| Some((o.parse().ok()?, g.parse().ok()?))).collect();
    let changed: Vec<(u32, u64)> = index.known().iter().copied().filter(|(o, g)| (hsp_client::LINK_FIRST..=hsp_client::LINK_LAST).contains(o) && seen.get(o) != Some(g)).collect();
    if changed.is_empty() {
        return Ok(());
    }
    let mut more = vec![];
    for (object, generation) in changed {
        if let Ok(Some(b)) = get(shell, cfg, client, index, object) {
            if binding::read(&cfg.node, cfg.namespace, &b).is_ok_and(|(_, n)| link_object(n) == object) {
                more.extend_from_slice(&b);
            }
        }
        seen.insert(object, generation);
    }
    std::fs::write(cfg.state.join("bindings"), bindings(cfg, &more)).map_err(|e| format!("the state's bindings: {e}"))?;
    let text: String = seen.iter().map(|(o, g)| format!("{o}\t{g}\n")).collect();
    std::fs::write(&path, text).map_err(|e| format!("the state's bindings: {e}"))
}

/// This device says which number the node knows it by, signed with the key the roster names, in an object
/// of its own that every member reads. Returns the number; `None`: the node does not say (an older node),
/// and nothing is stored. Done by `enrol`, `join` and `recover`; a device enrolled before runs it once.
pub fn bind(shell: &mut Shell<'_, '_>, cfg: &Config<'_>) -> Result<Option<u64>, String> {
    let me = device(cfg.state)?;
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    keep_up(shell, cfg, &mut client, &mut index)?;
    bind_with(shell, cfg, &mut client, &mut index, &me)
}

fn bind_with(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>, me: &Keys) -> Result<Option<u64>, String> {
    let Some(number) = my_number(shell, client)? else { return Ok(None) };
    let mine = binding::sign(&cfg.node, cfg.namespace, me, number);
    let object = link_object(number);
    // Stored again whenever the node does not hold it as this device signs it.
    if get(shell, cfg, client, index, object).ok().flatten().as_deref() != Some(&mine[..]) {
        put(shell, cfg, client, index, object, &mine)?;
    }
    std::fs::write(cfg.state.join("bindings"), bindings(cfg, &mine)).map_err(|e| format!("the state's bindings: {e}"))?;
    Ok(Some(number))
}

/// The numbers the member with the signing key `sign` stated for itself in `links`, oldest first, that can
/// be used: not `own` (the asking device's), and not one that another member names too. One of the two is
/// then not telling the truth, and removing the wrong device would leave the right one in.
fn numbers(cfg: &Config<'_>, roster: &Roster, links: &[u8], sign: &[u8; 32], own: Option<u64>) -> Vec<u64> {
    let read: Vec<([u8; 32], u64)> = links.chunks(BINDING).filter_map(|b| binding::read(&cfg.node, cfg.namespace, b).ok()).collect();
    let shared = |n: u64| read.iter().any(|(signer, m)| *m == n && signer != sign && roster.member(signer));
    read.iter().filter(|(signer, n)| signer == sign && Some(*n) != own && !shared(*n)).map(|b| b.1).collect()
}

/// A member asks the node to end the access of the device with the fingerprint `shown`: every session of
/// it closed, its key forgotten, as when the owner removes it in Mission Control. **Run before [`revoke`]**:
/// a revoked device that still has a session can write over the key records (`key-management.md`, section
/// 5a). Nothing on the roster changes here.
///
/// - The node takes it only from a device with the owner's right, and never for the asking device.
/// - The number it names is the one the device stated ([`bind`]). An honest node lets a device state only
///   its own; a number two members name is still not used.
/// - **Nothing at the node that a device can write over stops this**: the device is named by the roster and the
///   links this device kept, if the node's no longer read. Whether the asking device is still on the roster is
///   not asked either: a member can revoke any other, the owner's device included, and the node decides by
///   the owner's right it gave.
pub fn remove_at_node(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, shown: &str) -> Result<AtNode, String> {
    let me = device(cfg.state)?;
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    let (roster, _) = standing(shell, cfg, &mut client, &index)?;
    let gone = roster.members().find(|(m, recovery)| !recovery && print(&fingerprint(m)).eq_ignore_ascii_case(shown.trim())).ok_or("no device on the roster has that fingerprint (`hsp-sync members` lists them)")?.0;
    if gone.sign == me.public().sign {
        return Err("a device does not remove itself: do it from another device".into());
    }
    note_bindings(shell, cfg, &mut client, &index)?;
    let all = bindings(cfg, &[]);
    let own = my_number(shell, &mut client)?;
    let numbers = numbers(cfg, &roster, &all, &gone.sign, own);
    let mut done = AtNode::NoLink;
    // Every number it ever named: a device paired again has a new one, and the old one is gone already.
    for number in numbers {
        let mut msg = vec![0u8; MSG_MAX];
        let (len, request) = client.remove_device(&mut msg, number).map_err(|e| why("the device is not removed", e))?;
        let mut tries = 0;
        let at = loop {
            let (message, _) = ask(shell, &msg[..len], &[])?;
            match hsp_client::device_removed(&shell.answer[..message], request) {
                Ok(_) => break AtNode::Removed(number),
                Err(e) if again(&e, &mut tries) => {}
                Err(hsp_client::Error::Refused(hsp_client::code::NOT_FOUND, _)) => break AtNode::Gone(number),
                Err(hsp_client::Error::Refused(hsp_client::code::UNKNOWN_COMMAND, _)) => return Ok(AtNode::Unsupported),
                Err(hsp_client::Error::Refused(super::DENIED, _)) => return Ok(AtNode::Denied),
                Err(e) => return Err(why("the device is not removed", e)),
            }
        };
        if matches!(at, AtNode::Removed(_)) || done == AtNode::NoLink {
            done = at;
        }
    }
    Ok(done)
}

const BUSY: &str = "not done: other members keep changing the member list. Run again";

/// Before try number `race`: devices that met once do not meet again at the same distance, each waits its own
/// time.
fn pause(cfg: &Config<'_>, race: u32) -> Result<(), String> {
    if race > 0 {
        let own = device(cfg.state)?.public().sign[0];
        std::thread::sleep(std::time::Duration::from_millis(u64::from(race) * (5 + u64::from(own % 16))));
    }
    Ok(())
}

fn newest_of(held: &BTreeMap<u32, Key>) -> u32 {
    held.keys().next_back().copied().unwrap_or(0)
}

/// What is wrong when the roster this device last read asks for a newer key than it holds.
fn unfinished(cfg: &Config<'_>) -> Result<Option<String>, String> {
    if known(cfg.state).is_none() {
        return Ok(None);
    }
    let (wanted, newest) = (kept_roster(cfg)?.epochs(), newest_of(&keys(cfg.state)?));
    Ok((newest < wanted).then(|| format!("a member was taken off the roster and its new key is not here: this device holds epoch {newest} and the roster asks for {wanted}. The run that revoked was cut off, or the node holds the key back. Nothing is stored under the old key, which that member has. `repair` on a member makes the new one")))
}

/// Nothing is sealed, and no key given, while a revocation is under way: it is waited for, a bounded time,
/// and then refused.
pub(crate) fn settled(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>) -> Result<(), String> {
    for race in 1..=RACES {
        if unfinished(cfg)?.is_none() {
            return Ok(());
        }
        pause(cfg, race)?;
        refresh(shell, client, index)?;
        save_index(cfg, index)?;
        keep_up(shell, cfg, client, index)?;
    }
    unfinished(cfg)?.map_or(Ok(()), Err)
}

/// Whether the node holds a newer roster than the index knows: one request, for the roster's generation alone.
pub(crate) fn list_moved(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, index: &Index<'_>) -> Result<bool, String> {
    if known(cfg.state).is_none() {
        return Ok(false);
    }
    let (mut msg, held) = (vec![0u8; MSG_MAX], index.floor(ROSTER));
    let mut download = Download::new(Client::new(cfg.namespace), ROSTER, cfg.window).at_least(held);
    let mut tries = 0;
    loop {
        let Some(s) = download.next(&mut msg).map_err(|e| why("the roster is not read", e))? else { return Ok(false) };
        let (message, _) = ask(shell, &msg[..s.msg], &[])?;
        match download.answer(&shell.answer[..message], &[]) {
            Ok(Got::Info { generation, .. }) => return Ok(generation > held),
            Ok(_) => {}
            Err(e) if again(&e, &mut tries) => {}
            Err(e) => return Err(why("the roster is not read", e)),
        }
    }
}

/// The links the node holds that this device cannot make (at most the last [`FOREIGN`]), then every one it
/// can: two members that begin an epoch at once do not take each other's away.
fn links_with(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>, held: &BTreeMap<u32, Key>) -> Result<Vec<u8>, String> {
    let mine = links_of(cfg, held);
    let theirs = get(shell, cfg, client, index, LINKS).ok().flatten().unwrap_or_default();
    let foreign: Vec<&[u8; LINK]> = theirs.as_chunks::<LINK>().0.iter().filter(|l| !mine.as_chunks::<LINK>().0.contains(l)).collect();
    Ok(foreign[foreign.len().saturating_sub(FOREIGN)..].iter().copied().flatten().copied().chain(mine.iter().copied()).collect())
}

const FOREIGN: usize = 16;

/// The new namespace keys the roster asks for ([`Roster::epochs`]), and `at_least` that epoch: drawn, wrapped to
/// every member, with a link from each back to the one before. Returns the newest epoch, which may be one
/// another member made meanwhile.
///
/// **This device keeps a new key only once the node holds it for every member.** A run cut off before that
/// leaves no key behind that only this device has; the next `revoke` or `repair` draws another.
fn wrap_epochs(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &mut Index<'_>, me: &Keys, at_least: u32, entropy: &mut dyn EntropySource) -> Result<u32, String> {
    let mut drawn: BTreeMap<u32, Key> = BTreeMap::new();
    for race in 0..RACES {
        if race > 0 {
            pause(cfg, race)?;
            refresh(shell, client, index)?;
            save_index(cfg, index)?;
        }
        let chain = get(shell, cfg, client, index, ROSTER)?.ok_or("the node holds no roster")?;
        let roster = roster_of(cfg, &chain, known(cfg.state))?;
        if !roster.member(&me.public().sign) {
            return Err("this device is on the roster no longer: a member revoked it".into());
        }
        let mut held = keys(cfg.state)?;
        if take_keys(shell, cfg, client, index, &roster, me, &mut held)? {
            save_keys(cfg.state, &held)?;
        }
        let newest = newest_of(&held);
        let mut ring = whole(get(shell, cfg, client, index, KEYRING)?.unwrap_or_default());
        // A key another member made is enough, unless it was wrapped to somebody who has left since.
        let leaked = ring.as_chunks::<ENVELOPE>().0.iter().filter_map(|e| envelope::of(e.as_slice())).any(|(e, to)| e == newest && !roster.members().any(|m| m.0.kex == to));
        let wanted = at_least.max(roster.epochs()).max(if race > 0 && leaked { newest.saturating_add(1) } else { 0 });
        if newest >= wanted {
            save_known(cfg.state, &roster, &chain, index)?;
            return Ok(newest);
        }
        for epoch in newest + 1..=wanted {
            let key = match drawn.get(&epoch) {
                Some(key) => key.clone(),
                None => Key::new(entropy.fill_32().map_err(|_| "no random numbers")?),
            };
            drawn.insert(epoch, key.clone());
            held.insert(epoch, key);
        }
        let key = &held[&wanted];
        for (to, _) in roster.members() {
            let ephemeral = entropy.fill_32().map_err(|_| "no random numbers")?;
            ring.extend_from_slice(&envelope::seal(&roster, me, &to, wanted, key, &ephemeral).ok_or("the key does not wrap")?);
        }
        let links = links_with(shell, cfg, client, index, &held)?;
        // The links first: who opens the new key can then come to every one before it.
        if put_over(shell, cfg, client, index, LINKS, &links)? && put_over(shell, cfg, client, index, KEYRING, &ring)? {
            save_keys(cfg.state, &held)?;
            save_known(cfg.state, &roster, &chain, index)?;
            return Ok(wanted);
        }
    }
    Err(BUSY.into())
}

/// A member names a new recovery key and begins a new epoch, so that the old recovery key reads nothing
/// stored from now on. For a recovery key that was lost, or seen by someone it should not have been. Returns
/// the new key to show once, and the new epoch.
pub fn new_recovery(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, entropy: &mut dyn EntropySource) -> Result<(String, u32), String> {
    let me = device(cfg.state)?;
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    let mut secret = entropy.fill_32().map_err(|_| "no random numbers")?;
    let recovery = Keys::recovery(&secret);
    let text = print(&recovery_text(&secret));
    secret.fill(0);
    for race in 0..RACES {
        pause(cfg, race)?;
        refresh(shell, &mut client, &mut index)?;
        save_index(cfg, &index)?;
        keep_up(shell, cfg, &mut client, &mut index)?;
        let (epoch, _) = newest_key(cfg.state)?;
        let mut chain = get(shell, cfg, &mut client, &index, ROSTER)?.ok_or("the node holds no roster")?;
        let mut roster = roster_of(cfg, &chain, known(cfg.state))?;
        let entry = Entry::sign(&roster, Kind::Recovery, &recovery.public(), &me);
        roster.take(&entry).map_err(|e| format!("the roster refuses it ({e:?}): this device is a member no longer"))?;
        chain.extend_from_slice(&entry);
        if !put_over(shell, cfg, &mut client, &mut index, ROSTER, &chain)? {
            continue;
        }
        let next = wrap_epochs(shell, cfg, &mut client, &mut index, &me, epoch.checked_add(1).ok_or("no epoch is left")?, entropy)?;
        // Stored last. The record of the key before goes: that key is a member no longer.
        put(shell, cfg, &mut client, &mut index, ANCHORS, &anchor::sign(&roster, &recovery))?;
        return Ok((text, next));
    }
    Err(BUSY.into())
}

/// A member puts the records back as it knows them: the roster from the copy this device keeps, if the node's
/// no longer passes through what the device saw; every link it can make; and the newest key wrapped to every
/// member again. For after a device with a session, a revoked one among them, wrote over the records.
/// Returns whether the roster was put back, and how many members were given the key.
///
/// Records that were deleted, or that the node lists older, are stored anew: what they said is checked
/// against this device's copies and not against their number.
pub fn repair(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, entropy: &mut dyn EntropySource) -> Result<(bool, usize), String> {
    let me = device(cfg.state)?;
    let mine = known(cfg.state).ok_or("this device has seen no roster")?;
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    for f in refresh(shell, &mut client, &mut index)? {
        if matches!(f, super::Finding::Gone { object, .. } | super::Finding::Stale { object, .. } if object >= RESERVED) {
            index.accept(f).map_err(index_why)?;
        }
    }
    save_index(cfg, &index)?;
    // The node's roster is used if it is good: it may be longer than this device's copy.
    let theirs = get(shell, cfg, &mut client, &index, ROSTER).ok().flatten().filter(|c| roster_of(cfg, c, Some(mine)).is_ok());
    let put_back = theirs.is_none();
    let chain = match theirs {
        Some(chain) => chain,
        None => std::fs::read(cfg.state.join("chain")).map_err(|_| "this device kept no copy of the roster: another member must repair")?,
    };
    let roster = roster_of(cfg, &chain, Some(mine))?;
    if !roster.member(&me.public().sign) {
        return Err("this device is on the roster no longer: a member repairs".into());
    }
    if put_back {
        put(shell, cfg, &mut client, &mut index, ROSTER, &chain)?;
    }
    // A revocation that was cut off is finished here: the key it was for is made.
    wrap_epochs(shell, cfg, &mut client, &mut index, &me, 0, entropy)?;
    let mut held = keys(cfg.state)?;
    take_keys(shell, cfg, &mut client, &index, &roster, &me, &mut held)?;
    save_keys(cfg.state, &held)?;
    let (epoch, key) = held.iter().next_back().map(|(e, k)| (*e, k.clone())).ok_or("this device holds no key")?;
    let mut ring = whole(get(shell, cfg, &mut client, &index, KEYRING).ok().flatten().unwrap_or_default());
    let mut given = 0;
    for (to, _) in roster.members() {
        let ephemeral = entropy.fill_32().map_err(|_| "no random numbers")?;
        ring.extend_from_slice(&envelope::seal(&roster, &me, &to, epoch, &key, &ephemeral).ok_or("the key does not wrap")?);
        given += 1;
    }
    let links = links_with(shell, cfg, &mut client, &index, &held)?;
    put(shell, cfg, &mut client, &mut index, LINKS, &links)?;
    put(shell, cfg, &mut client, &mut index, KEYRING, &ring)?;
    // The checkpoints too, if the node's are older than the ones this device read.
    let (all, withheld) = marks(shell, cfg, &mut client, &index, &roster)?;
    if withheld > 0 {
        put(shell, cfg, &mut client, &mut index, CHECKPOINTS, &all)?;
    }
    save_known(cfg.state, &roster, &chain, &index)?;
    Ok((put_back, given))
}

/// For tests of what a device with a session can do to the records: store `bytes` as the record `object`.
#[doc(hidden)]
pub fn overwrite(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, object: u32, bytes: &[u8]) -> Result<(), String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    put(shell, cfg, &mut client, &mut index, object, bytes)
}

/// For tests: the record `object` as the node holds it.
#[doc(hidden)]
pub fn record(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, object: u32) -> Result<Option<Vec<u8>>, String> {
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    get(shell, cfg, &mut client, &index, object)
}

/// Every device is lost: a new device (after `request`) is signed in by the recovery key the owner typed, and
/// takes every epoch's key. Returns the devices on the roster and the epochs it holds.
///
/// **Not checked against anything the owner holds but the recovery key**, and that is not enough: the
/// recovery key's public half is in the roster the node stores, so a node can make up a roster of its own
/// that names it, and wrap a key it knows to it. The new device would take that key and seal its files under
/// it. [`recover_checked`] closes it and is what the shell's `recover` does unless told otherwise.
pub fn recover(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, typed: &str, entropy: &mut dyn EntropySource) -> Result<(usize, usize), String> {
    recover_with(shell, cfg, typed, None, Record::Unread, entropy)
}

/// [`recover`] with the recovery key and nothing else on paper: the node's roster must pass through the
/// point the recovery key itself signed when it was made (`hsp_client::keys::anchor`). A roster the node
/// made up around the key's public half does not pass, and nothing is taken or written. A node that holds
/// no such record, or a damaged one, is refused too: the owner then uses [`recover_checked`] with a
/// `ROSTER` line, and nothing falls back by itself.
///
/// **What it does not cover:** a node that serves the roster as it was when the key was made and hides
/// what came after. A `ROSTER` line kept from a later day covers up to that day.
pub fn recover_signed(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, typed: &str, entropy: &mut dyn EntropySource) -> Result<(usize, usize), String> {
    recover_with(shell, cfg, typed, None, Record::Needed, entropy).map_err(not_signed)
}

/// [`recover`], and the node's roster must pass through `head`: a `ROSTER` line the owner kept with the
/// recovery key (`enrol` shows the first; any later one from `admit` or `members` does as well, since the
/// chain only grows). A roster the node made up does not pass, and nothing is taken or written. If the node
/// also holds the recovery key's own record, the roster must pass through that point as well.
pub fn recover_checked(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, typed: &str, head: &str, entropy: &mut dyn EntropySource) -> Result<(usize, usize), String> {
    let head = head_of(head)?;
    recover_with(shell, cfg, typed, Some(head), Record::IfThere, entropy).map_err(not_shown)
}

/// What a recovery does with the recovery key's own record.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Record {
    /// Not read: the bench's way.
    Unread,
    /// Used if the node holds one this key signed: a household enrolled before the record has none.
    IfThere,
    /// Nothing is taken without it.
    Needed,
}

const NOT_SIGNED: &str = "does not pass through the point the recovery key signed";

fn not_signed(e: String) -> String {
    if e.contains("does not pass through") {
        format!("the node's roster {NOT_SIGNED}: the node serves another household's roster or one it made up. Nothing was taken from it")
    } else {
        e
    }
}

/// The point the typed recovery key signed, from the records the node holds. `None`: the node holds no
/// record this key signed, or none that is whole.
fn signed_point(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>, recovery: &Keys) -> Result<Option<(u32, [u8; 32])>, String> {
    let records = get(shell, cfg, client, index, ANCHORS)?.unwrap_or_default();
    let key = recovery.public().sign;
    Ok(records.chunks(ANCHOR).find_map(|r| anchor::read(&cfg.node, cfg.namespace, &key, r).ok()))
}

/// A `ROSTER` line as the person carried it: the number of entries, a dash, the hash of the last.
fn head_of(text: &str) -> Result<(u32, [u8; 32]), String> {
    let parsed = text.trim().split_once('-').and_then(|(len, h)| Some((len.parse::<u32>().ok().filter(|l| *l > 0)?, unhex32(h)?)));
    parsed.ok_or_else(|| "--roster is a ROSTER line an enrolled device showed (`enrol`, `admit`, `members`): a number, a dash, 64 hex digits".to_string())
}

/// What a roster that does not pass through the carried head is called.
fn not_shown(e: String) -> String {
    if e.contains("does not pass through") && !e.contains(NOT_SIGNED) {
        "the node's roster is not the one the enrolled device showed: it does not pass through that head. The node serves another household's roster, an older one, or one it made up. Nothing was taken from it".to_string()
    } else {
        e
    }
}

fn recover_with(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, typed: &str, shown: Option<(u32, [u8; 32])>, record: Record, entropy: &mut dyn EntropySource) -> Result<(usize, usize), String> {
    let me = device(cfg.state)?;
    if cfg.state.join("key").exists() {
        return Err("this state holds a namespace key already".into());
    }
    let mut secret = recovery_from_text(typed.as_bytes()).ok_or("that is not a recovery key: 55 letters and digits, and its check does not hold")?;
    let recovery = Keys::recovery(&secret);
    secret.fill(0);
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    let mut chain = get(shell, cfg, &mut client, &index, ROSTER)?.ok_or("the node holds no roster for this namespace")?;
    let signed = match record {
        Record::Unread => None,
        Record::IfThere | Record::Needed => signed_point(shell, cfg, &mut client, &index, &recovery)?,
    };
    if record == Record::Needed && signed.is_none() {
        return Err("the node holds no record signed by this recovery key: the household was enrolled before such records, or the record was removed or damaged. Run `recover --roster` with a ROSTER line kept with the key. Nothing was taken".into());
    }
    if let Some(point) = signed {
        roster_of(cfg, &chain, Some(point)).map_err(not_signed)?;
    }
    let mut roster = roster_of(cfg, &chain, shown.or(known(cfg.state)))?;
    if !roster.member(&recovery.public().sign) {
        return Err("the roster does not name this recovery key: it was replaced, or it is another namespace's".into());
    }
    let mut held = BTreeMap::new();
    take_keys(shell, cfg, &mut client, &index, &roster, &recovery, &mut held)?;
    let (epoch, newest) = held.iter().next_back().ok_or("no member has wrapped a key to the recovery key")?;
    if !roster.member(&me.public().sign) {
        let entry = Entry::sign(&roster, Kind::Add, &me.public(), &recovery);
        roster.take(&entry).map_err(|e| format!("the roster refuses this device ({e:?})"))?;
        chain.extend_from_slice(&entry);
    }
    let mut ring = whole(get(shell, cfg, &mut client, &index, KEYRING)?.unwrap_or_default());
    let ephemeral = entropy.fill_32().map_err(|_| "no random numbers")?;
    ring.extend_from_slice(&envelope::seal(&roster, &recovery, &me.public(), *epoch, newest, &ephemeral).ok_or("the key does not wrap")?);
    put(shell, cfg, &mut client, &mut index, ROSTER, &chain)?;
    put(shell, cfg, &mut client, &mut index, KEYRING, &ring)?;
    // Kept once the node holds both: a run cut off before this is run again from the start.
    save_known(cfg.state, &roster, &chain, &index)?;
    save_keys(cfg.state, &held)?;
    if newest_of(&held) < roster.epochs() {
        wrap_epochs(shell, cfg, &mut client, &mut index, &me, 0, entropy)?;
    }
    bind_with(shell, cfg, &mut client, &mut index, &me)?;
    Ok((roster.members().filter(|m| !m.1).count(), held.len()))
}

/// The roster this state last read, as the text an enrolled device shows for a new one to check against
/// ([`join_checked`]): the number of entries, then the hash of the last. Nothing secret.
pub fn roster_head(state: &Path) -> Option<String> {
    known(state).map(|(len, head)| format!("{len}-{}", hex(&head)))
}

/// The new device takes its key: the number of devices on the roster it joined.
///
/// **Not checked on first contact:** a device that has seen no roster takes the one the node serves, if its
/// chain is whole, is for this node and names this device. A node that makes up a roster of its own, adds
/// the device and wraps a key it knows passes that, and the device would then seal its files under a key the
/// node holds. [`join_checked`] closes it and is what the shell's `join` does unless told otherwise.
pub fn join(shell: &mut Shell<'_, '_>, cfg: &Config<'_>) -> Result<usize, String> {
    join_with(shell, cfg, None)
}

/// [`join`], and the node's roster must pass through `head`: what the enrolled device showed after `admit`
/// ([`roster_head`]), carried to this device by the person and not by the node. A roster the node made up,
/// or an older or other household's, does not pass, and nothing is taken from it. A roster that has grown
/// since the head was shown does pass.
pub fn join_checked(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, head: &str) -> Result<usize, String> {
    let head = head_of(head)?;
    join_with(shell, cfg, Some(head)).map_err(not_shown)
}

fn join_with(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, shown: Option<(u32, [u8; 32])>) -> Result<usize, String> {
    let me = device(cfg.state)?;
    if cfg.state.join("key").exists() {
        return Err("this state holds a namespace key already".into());
    }
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    let chain = get(shell, cfg, &mut client, &index, ROSTER)?.ok_or("the node holds no roster for this namespace")?;
    // What the person carried over goes first; a state that read a roster before is held to that one too.
    let roster = roster_of(cfg, &chain, shown.or(known(cfg.state)))?;
    if let (Some(_), Some(k)) = (shown, known(cfg.state)) {
        roster_of(cfg, &chain, Some(k))?;
    }
    if !roster.member(&me.public().sign) {
        return Err("this device is not on the roster: run `admit` for it on an enrolled device first".into());
    }
    let mut held = BTreeMap::new();
    if !take_keys(shell, cfg, &mut client, &index, &roster, &me, &mut held)? {
        return Err("no member has wrapped the namespace key to this device yet".into());
    }
    save_keys(cfg.state, &held)?;
    save_index(cfg, &index)?;
    save_known(cfg.state, &roster, &chain, &index)?;
    bind_with(shell, cfg, &mut client, &mut index, &me)?;
    Ok(roster.members().filter(|m| !m.1).count())
}
