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
//! Not here: revoking a device and the new epoch that follows, recovery, checkpoints. The library has them
//! (`hsp-client/tests/keys.rs`); this shell holds one key of one epoch.

use super::{again, ask, hex, index_why, key, open_index, refresh, replace, save_index, unhex32, Config, EPOCH, ROOM};
use hsp_client::index::Index;
use hsp_client::keys::{envelope, fingerprint, recovery_text, Entry, Keys, Kind, Public, Roster, ENTRY, ENVELOPE};
use hsp_client::{Client, Download, Got, Sent, Source, Upload, BLOCK};
use hsp_measure::{why, Shell, MSG_MAX};
use htp_noise::entropy::EntropySource;
use std::io::Write;
use std::path::Path;

/// Object numbers from here up are the shell's own records, not files.
pub const RESERVED: u32 = u32::MAX - 15;
/// The roster: its entries one after another.
pub const ROSTER: u32 = u32::MAX - 1;
/// The envelopes of the namespace key, one after another.
pub const KEYRING: u32 = u32::MAX - 2;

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
    let mut padded = bytes.to_vec();
    padded.resize(bytes.len().div_ceil(BLOCK).max(1) * BLOCK, 0);
    let manifest = u32::try_from(bytes.len()).map_err(|_| "a record too long")?.to_be_bytes();
    let (mut msg, mut bulk, mut hashes) = (vec![0u8; MSG_MAX], vec![0u8; cfg.window as usize * BLOCK], vec![[0u8; 32]; 1]);
    let mut upload = Upload::new(*client, object, index.floor(object), cfg.window, &manifest, &mut hashes);
    let mut tries = 0;
    let generation = loop {
        let s = upload.next(&mut Raw(&padded), &mut msg, &mut bulk).map_err(|e| why("the record is not stored", e))?;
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
    index.hold(object, generation).map_err(index_why)?;
    if let Some(root) = root {
        index.see(root).map_err(index_why)?;
    }
    save_index(cfg, index)
}

/// The record `object` as the node holds it now, at no older a generation than the index knows. `None`: the
/// index knows no such object.
fn get(shell: &mut Shell<'_, '_>, cfg: &Config<'_>, client: &mut Client, index: &Index<'_>, object: u32) -> Result<Option<Vec<u8>>, String> {
    let held = index.floor(object);
    if held == 0 {
        return Ok(None);
    }
    let mut msg = vec![0u8; MSG_MAX];
    let mut download = Download::new(*client, object, cfg.window).at_least(held);
    let (mut len, mut bytes, mut tries) = (None, vec![], 0);
    loop {
        let Some(s) = download.next(&mut msg).map_err(|e| why("the record is not read", e))? else { break };
        let (message, total) = ask(shell, &msg[..s.msg], &[])?;
        let (answer, data) = shell.answer[..total].split_at(message);
        match download.answer(answer, data) {
            Ok(Got::Info { manifest, .. }) => len = Some(u32::from_be_bytes(manifest.try_into().map_err(|_| "the record's manifest is not a length")?) as usize),
            Ok(Got::Part { .. }) => bytes.extend_from_slice(data),
            Err(e) if again(&e, &mut tries) => {}
            Err(e) => return Err(why("the record is not read", e)),
        }
    }
    *client = download.client();
    let len = len.filter(|l| *l <= bytes.len()).ok_or("the record is shorter than its manifest says")?;
    bytes.truncate(len);
    Ok(Some(bytes))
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
    let (len, head) = text.trim().split_once('\t')?;
    Some((len.parse().ok()?, unhex32(head)?))
}

fn save_known(state: &Path, roster: &Roster) -> Result<(), String> {
    let (len, head) = roster.head();
    replace(&state.join("roster"), format!("{len}\t{}\n", hex(&head)).as_bytes())
}

/// Read the chain the node holds and check every entry. With `known`, the chain must pass through it.
fn roster_of(cfg: &Config<'_>, chain: &[u8], known: Option<(u32, [u8; 32])>) -> Result<Roster, String> {
    if chain.is_empty() || chain.len() % ENTRY != 0 {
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
    let (namespace_key, me) = (key(cfg.state)?, device(cfg.state)?);
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    if index.floor(ROSTER) != 0 || known(cfg.state).is_some() {
        return Err("this namespace has a roster already: a new device is added with `request`, `admit` and `join`".into());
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
        ring.extend_from_slice(&envelope::seal(&roster, &me, &to, EPOCH, &namespace_key, &ephemeral).ok_or("the key does not wrap")?);
    }
    // The envelopes first: a roster without them would name members who cannot read.
    put(shell, cfg, &mut client, &mut index, KEYRING, &ring)?;
    put(shell, cfg, &mut client, &mut index, ROSTER, &chain)?;
    save_known(cfg.state, &roster)?;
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
    let (namespace_key, me) = (key(cfg.state)?, device(cfg.state)?);
    let new = public_of(public).ok_or("--device is the 128 hex digits `hsp-sync request` printed")?;
    if !print(&fingerprint(&new)).eq_ignore_ascii_case(shown.trim()) {
        return Err("the fingerprint is not the one of these keys: not the device you are looking at. Nothing was added".into());
    }
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    save_index(cfg, &index)?;
    let mine = known(cfg.state).ok_or("this device has seen no roster: run `enrol` on the first device, or `join` on this one")?;
    let mut chain = get(shell, cfg, &mut client, &index, ROSTER)?.ok_or("the node holds no roster")?;
    let mut roster = roster_of(cfg, &chain, Some(mine))?;
    // What another member added since is now seen, whether or not the next step succeeds.
    save_known(cfg.state, &roster)?;
    let entry = Entry::sign(&roster, Kind::Add, &new, &me);
    roster.take(&entry).map_err(|e| format!("the roster refuses the device ({e:?}): it is a member already, this device is one no longer, or there is no room"))?;
    chain.extend_from_slice(&entry);
    let mut ring = get(shell, cfg, &mut client, &index, KEYRING)?.unwrap_or_default();
    let ephemeral = entropy.fill_32().map_err(|_| "no random numbers")?;
    ring.extend_from_slice(&envelope::seal(&roster, &me, &new, EPOCH, &namespace_key, &ephemeral).ok_or("the key does not wrap to that device's key")?);
    put(shell, cfg, &mut client, &mut index, ROSTER, &chain)?;
    put(shell, cfg, &mut client, &mut index, KEYRING, &ring)?;
    save_known(cfg.state, &roster)?;
    Ok(roster.members().filter(|m| !m.1).count())
}

/// The new device takes its key: the number of devices on the roster it joined.
pub fn join(shell: &mut Shell<'_, '_>, cfg: &Config<'_>) -> Result<usize, String> {
    let me = device(cfg.state)?;
    let path = cfg.state.join("key");
    if path.exists() {
        return Err("this state holds a namespace key already".into());
    }
    let mut room = vec![(0u32, 0u64); ROOM];
    let mut index = open_index(cfg, &mut room)?;
    let mut client = Client::new(cfg.namespace);
    refresh(shell, &mut client, &mut index)?;
    let chain = get(shell, cfg, &mut client, &index, ROSTER)?.ok_or("the node holds no roster for this namespace")?;
    let roster = roster_of(cfg, &chain, known(cfg.state))?;
    if !roster.member(&me.public().sign) {
        return Err("this device is not on the roster: run `admit` for it on an enrolled device first".into());
    }
    let ring = get(shell, cfg, &mut client, &index, KEYRING)?.unwrap_or_default();
    let mine = me.public().kex;
    // The newest envelope for this device that a member made. One that does not open is passed over: the node
    // can add what it likes to the ring, and none of it opens.
    let opened = ring.chunks(ENVELOPE).rev().filter(|e| envelope::of(e).is_some_and(|(_, to)| to == mine)).find_map(|e| envelope::open(&roster, &me, e).ok());
    let (epoch, namespace_key) = opened.ok_or("no member has wrapped the namespace key to this device yet")?;
    if epoch != EPOCH {
        return Err(format!("the key is of epoch {epoch}, and this shell holds one key of epoch {EPOCH}"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut f = options.open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(format!("{}\n", hex(namespace_key.expose())).as_bytes()).and_then(|()| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))?;
    save_index(cfg, &index)?;
    save_known(cfg.state, &roster)?;
    Ok(roster.members().filter(|m| !m.1).count())
}
