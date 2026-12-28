// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A node for the device's tests, played from the pieces a node has: `pair::Window`, the responder and the
//! record functions of `htp-noise` (the crate the kernel links), `hsp_link::desk::Desk` (one buffer for all
//! sessions, taken in turns), and the command core on the storage engine. Several devices can use it at once
//! ([`Node::take`]). It can also be deaf, ask for a cookie first, or spoil its answer.
#![allow(dead_code)]
use hpsf::sim::Ram;
use hpsf::{Block, BlockDev, Fs, IoError, BLOCK};
use hsp_core::{Authority, Core, Rights, Volume};
use hsp_link::device::{Device, Error, OUT_MAX};
use hsp_link::pairing::KEY_DATAGRAM;
use hsp_link::remote::Event;
use hsp_link::desk::Desk;
use hsp_link::{ACK, FRAME_MAX, STREAM_MAX};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::htp_hs::{self, Hs};
use htp_noise::{htp_rec, responder_read_msg1_suites, responder_read_msg1_with, responder_write_msg2, HsReasm, RecordRx, RecordTx, RekeyPolicy, ResponderRandomness, ResponderStatic};
use htp_wire::control::Message;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use htp_wire::pair::{self, Endpoint, Enroll, Invite, Suite, Window, CODE_LEN};

pub const WINDOW: u32 = 16;
pub const MSG_MAX: usize = 1400;
pub const BULK: usize = WINDOW as usize * BLOCK;
pub const CODE: [u8; CODE_LEN] = [0x5a; CODE_LEN];
/// Sessions at once, and of one device, as the kernel's table has them (`htpnode::SLOTS`, `PER_DEVICE`).
pub const SLOTS: usize = 8;
pub const PER_DEVICE: usize = 2;
/// What a storage frame is called inside a record (specification section 6).
pub const STORAGE: u8 = 3;
/// What a control message is called there.
pub const CONTROL: u8 = 2;

pub struct Counter(pub u8);
impl EntropySource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for b in out {
            self.0 = self.0.wrapping_mul(13).wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

/// Who a session's commands come from: the node knows it from the handshake, never from a message.
pub struct Who(pub u64, pub Volume);
impl Authority for Who {
    fn device(&self) -> u64 {
        self.0
    }
    fn rights(&self, _: u8, _: Option<&[u8]>) -> Rights {
        Rights { read: true, write: true, delete: true, status: true }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        self.1
    }
}

/// A device with the owner's right asking that another be removed: the node's own list decides.
struct Asking<'a> {
    device: u64,
    volume: Volume,
    grants: &'a [Grant],
    paired: &'a [u64],
    removed: &'a core::cell::RefCell<Vec<u64>>,
}
impl Authority for Asking<'_> {
    fn device(&self) -> u64 {
        self.device
    }
    fn rights(&self, namespace: u8, _: Option<&[u8]>) -> Rights {
        match self.grants.iter().find(|g| g.device == self.device) {
            Some(g) => g.rights.iter().find(|r| r.0 == namespace).map_or(Rights::default(), |r| r.1),
            None => Rights { read: true, write: true, delete: true, status: true },
        }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        self.grants.iter().find(|g| g.device == self.device).map_or(self.volume, |g| g.volume)
    }
    fn remove_device(&self, device: u64) -> hsp_core::Removal {
        if self.paired.contains(&device) && !self.removed.borrow().contains(&device) {
            self.removed.borrow_mut().push(device);
            hsp_core::Removal::Removed
        } else {
            hsp_core::Removal::Unknown
        }
    }
}

/// What the owner let one device do, namespace by namespace. A device with no grant has every right in each,
/// and the volume rights of [`Node::volume`].
#[derive(Clone, Debug)]
pub struct Grant {
    /// The node's number for the device ([`number`]).
    pub device: u64,
    /// A namespace that is not here: no right in it.
    pub rights: Vec<(u8, Rights)>,
    pub volume: Volume,
}

/// The number this node knows a device by: 1 for the one a test enrols first, a number from its key for
/// the others. A device learns its own from the status answer and from nowhere else.
pub fn number(first: Option<[u8; 32]>, key: &[u8; 32]) -> u64 {
    if first == Some(*key) {
        1
    } else {
        u64::from_le_bytes(core::array::from_fn(|i| key[i])) | 1 << 63
    }
}

/// Runs a command in the node's honest command core: the answer's message and its bulk data.
pub type Honest<'a> = dyn FnMut(&[u8], &[u8]) -> (Vec<u8>, Vec<u8>) + 'a;
/// A node that lies: it is given every command (message, bulk data) and what an honest node would do with one,
/// and says what the device is answered. It may run the command, another, several or none.
pub type Liar = Box<dyn FnMut(&[u8], &[u8], &mut Honest<'_>) -> (Vec<u8>, Vec<u8>) + Send>;

/// One session at the node.
pub struct Sess {
    /// The key its handshake proved.
    pub key: [u8; 32],
    pub own: u32,
    pub device: u32,
    tx: RecordTx,
    rx: RecordRx,
    /// Its place at the desk, its own while it is open.
    slot: usize,
    /// When a record of it last opened.
    heard: i64,
    pub commands: usize,
    /// The device closed it, or the node did: its keys are gone and its records are dropped.
    pub closed: bool,
}

pub struct Node {
    pub keys: ResponderStatic,
    pub window: Window,
    /// The one enrolled device's key.
    pub enrolled: Option<[u8; 32]>,
    /// More devices a test paired beforehand, and the numbers the owner had removed since.
    pub others: Vec<[u8; 32]>,
    pub removed: Vec<u64>,
    pub name: String,
    /// Handshakes under way, by the index their device chose.
    reasm: std::collections::HashMap<u32, HsReasm>,
    pub sessions: Vec<Sess>,
    /// The one buffer for requests and answers, and whose turn it is.
    desk: Desk<SLOTS>,
    buffer: Vec<u8>,
    /// Frames the desk took or refused because the buffer was another's.
    pub busy: usize,
    fs: Fs<'static, Disk>,
    /// When the power goes ([`Power`]).
    pub power: std::sync::Arc<Power>,
    core: Core<'static>,
    pub dropped: usize,
    /// The node hears nothing and says nothing.
    pub deaf: bool,
    /// Under load: a type 1 datagram is read only if it carries this cookie; otherwise the cookie is the answer.
    pub cookie: Option<[u8; htp_hs::COOKIE_LEN]>,
    /// Spoil the next handshake answer by one bit.
    pub spoil: bool,
    /// Type 1 datagrams that arrived, whatever was done with them.
    pub hellos: usize,
    /// The owner has not confirmed the device: a new session is told `WAIT`, and so is every storage frame.
    pub pending: bool,
    /// `CLOSE` messages that opened in a session.
    pub closes: usize,
    /// What the enrolled device may do to the whole volume: nothing unless a test sets it.
    pub volume: Volume,
    /// Seconds the storage core's clock is ahead of the link's: a test lets time pass for the core alone.
    pub ahead: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Set: every command goes through it, and it says what is answered.
    pub liar: Option<Liar>,
    /// Read at each command, so a test can change it between two.
    pub grants: std::sync::Arc<std::sync::Mutex<Vec<Grant>>>,
}

/// When the node loses power, counted in what its disk is asked to do (writes and flushes). A test sets it.
pub struct Power {
    /// Writes and flushes so far.
    pub events: AtomicUsize,
    /// The power goes in this one: the command it belongs to is never answered.
    pub fuse: AtomicUsize,
    /// What becomes of the writes the last flush did not cover: 0 none reaches the medium, 1 all do, any other
    /// number a choice drawn from it, single writes torn in half.
    pub fate: AtomicUsize,
    /// How often the node started again.
    pub starts: AtomicUsize,
}
impl Default for Power {
    fn default() -> Power {
        Power { events: AtomicUsize::new(0), fuse: AtomicUsize::new(usize::MAX), fate: AtomicUsize::new(0), starts: AtomicUsize::new(0) }
    }
}

/// A disk with a write cache that is lost with the power.
pub struct Disk {
    ram: Ram,
    /// Every write since the last flush: where, what was there, what was written.
    cached: Vec<(u64, Block, Block)>,
    power: std::sync::Arc<Power>,
    /// The power went: what the medium holds.
    left: Option<Ram>,
}
impl Disk {
    fn new(ram: Ram, power: std::sync::Arc<Power>) -> Disk {
        Disk { ram, cached: vec![], power, left: None }
    }
    /// What the medium holds if the power goes now.
    fn medium(&self) -> Ram {
        let mut m = self.ram.clone();
        for (n, old, _) in self.cached.iter().rev() {
            m.blocks[*n as usize] = *old;
        }
        let fate = self.power.fate.load(Relaxed);
        let mut draw = Lossy::new(fate as u32 ^ 0x5eed, 0);
        for (n, _, new) in &self.cached {
            let to = &mut m.blocks[*n as usize];
            match (fate, draw.draw() % 8) {
                (0, _) | (2.., 0..=2) => {}
                (2.., 3) => to[..BLOCK / 2].copy_from_slice(&new[..BLOCK / 2]),
                (2.., 4) => to[BLOCK / 2..].copy_from_slice(&new[BLOCK / 2..]),
                _ => *to = *new,
            }
        }
        m
    }
    fn event(&mut self) {
        if self.power.events.fetch_add(1, Relaxed) + 1 == self.power.fuse.load(Relaxed) {
            self.left = Some(self.medium());
        }
    }
}
impl BlockDev for Disk {
    fn blocks(&self) -> u64 {
        self.ram.blocks()
    }
    fn read(&mut self, n: u64, out: &mut Block) -> Result<(), IoError> {
        self.ram.read(n, out)
    }
    fn write(&mut self, n: u64, data: &Block) -> Result<(), IoError> {
        let mut old = [0u8; BLOCK];
        self.ram.read(n, &mut old)?;
        self.cached.push((n, old, *data));
        self.ram.write(n, data)?;
        self.event();
        Ok(())
    }
    fn flush(&mut self) -> Result<(), IoError> {
        self.event();
        self.cached.clear();
        Ok(())
    }
}

/// The store opened as the kernel's service opens it: changes held, the ledger and the count kept, and no
/// transfer from before.
fn open(d: Disk) -> Fs<'static, Disk> {
    let bitmap = Box::leak(vec![0u64; hpsf::Space::words(8192)].into_boxed_slice());
    let block = Box::leak(Box::new([0u8; BLOCK]));
    let mut fs = Fs::mount(d, bitmap, block).expect("a store that lost power opens");
    fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
    fs.keep_ledger(Box::leak(vec![Default::default(); 1024].into_boxed_slice()), Box::leak(vec![Default::default(); 1024].into_boxed_slice()), Box::leak(Box::new([[0u8; BLOCK]; 3])));
    fs.keep_changes(Box::leak(vec![Default::default(); 64].into_boxed_slice()));
    fs.forget_transfers().unwrap();
    fs
}

pub fn node() -> Node {
    node_with(Default::default())
}

pub fn node_with(power: std::sync::Arc<Power>) -> Node {
    let mut d = Ram::new(8192);
    Fs::format(&mut d).unwrap();
    let fs = open(Disk::new(d, power.clone()));
    let hashes = Box::leak(vec![[0u8; 32]; 64].into_boxed_slice());
    Node {
        keys: ResponderStatic::from_seeds(&[0x20; 32], &[0x21; 32], &[0x22; 32]),
        window: Window::open(CODE, 0),
        enrolled: None,
        others: vec![],
        removed: vec![],
        name: String::new(),
        reasm: Default::default(),
        sessions: vec![],
        desk: Desk::new(),
        buffer: vec![0; STREAM_MAX],
        busy: 0,
        fs,
        power,
        core: Core::new([7; 32], hashes),
        dropped: 0,
        deaf: false,
        cookie: None,
        spoil: false,
        hellos: 0,
        closes: 0,
        pending: false,
        volume: Volume::default(),
        ahead: Default::default(),
        liar: None,
        grants: Default::default(),
    }
}

impl Node {
    /// The power went in a write or a flush ([`Power::fuse`]).
    pub fn lost_power(&mut self) -> bool {
        self.fs.dev_mut().left.is_some()
    }

    /// The power goes now, unless it went before, and comes back: the node starts from what its medium holds.
    /// No session, no transfer and no answer of before is left; the paired devices are.
    pub fn start_again(&mut self) {
        let disk = self.fs.dev_mut();
        let medium = disk.left.take().unwrap_or_else(|| disk.medium());
        self.power.fuse.store(usize::MAX, Relaxed);
        let starts = self.power.starts.fetch_add(1, Relaxed) + 1;
        self.fs = open(Disk::new(medium, self.power.clone()));
        self.core = Core::new([7 + starts as u8; 32], Box::leak(vec![[0u8; 32]; 64].into_boxed_slice()));
        self.reasm.clear();
        self.sessions.clear();
        self.desk = Desk::new();
    }

    /// The node knows the time: wall-clock seconds since 1970. A lock on a snapshot needs it.
    pub fn set_wall(&mut self, wall: u64) {
        self.core.set_wall_clock(Some(wall));
    }

    /// The storage core's own timer at wall-clock time `wall`: idle transfers, and the node's own snapshots.
    #[allow(dead_code)]
    pub fn core_tick(&mut self, wall: u64) {
        self.core.set_wall_clock(Some(wall));
        self.core.tick(&mut self.fs, wall).expect("a direct engine never waits");
    }

    pub fn public(&self) -> pair::NodeKeys {
        let public = self.keys.public();
        let mut keys = pair::NodeKeys { x25519: public.x_pk(), mlkem_ek: [0; pair::MLKEM_EK_LEN] };
        keys.mlkem_ek.copy_from_slice(public.k_ek_bytes());
        keys
    }

    pub fn qr(&self) -> Vec<u8> {
        let mut endpoints = [None; pair::MAX_ADDRS];
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[192, 168, 1, 1]);
        endpoints[0] = Some(Endpoint { addr, len: 4, port: 51820 });
        let mut out = [0u8; 256];
        let n = Invite { keys_hash: self.public().hash(), code: CODE, endpoints }.encode(&mut out).unwrap();
        out[..n].to_vec()
    }

    /// A datagram arrived on the node's port: what it sends back. For a test with one device.
    pub fn datagram(&mut self, now: i64, d: &[u8]) -> Vec<Vec<u8>> {
        self.take(now, d).1.into_iter().map(|(_, d)| d).collect()
    }

    /// The same with several devices: the session the datagram belongs to (`None`: none yet, or none), and what
    /// the node sends, each with its session. `None` there: back to where the datagram came from.
    pub fn take(&mut self, now: i64, d: &[u8]) -> (Option<usize>, Vec<(Option<usize>, Vec<u8>)>) {
        if self.deaf {
            return (None, vec![]);
        }
        let back = |v: Vec<Vec<u8>>| v.into_iter().map(|d| (None, d)).collect();
        match d.first() {
            Some(5) => {
                let mut out = vec![0u8; KEY_DATAGRAM];
                (None, back(self.window.answer(now, d, &self.public(), &mut out).map(|_| vec![out]).unwrap_or_default()))
            }
            Some(1 | 7) => {
                let before = self.sessions.len();
                let out = back(self.hello(now, d));
                ((self.sessions.len() > before).then_some(before), out)
            }
            Some(4) => self.record(now, d),
            _ => {
                self.dropped += 1;
                (None, vec![])
            }
        }
    }

    /// Session `i` is over: its keys are not used again and its place at the desk is free.
    fn over(&mut self, i: usize) {
        if !core::mem::replace(&mut self.sessions[i].closed, true) {
            self.desk.ended(self.sessions[i].slot);
        }
    }

    /// A place for a new session of the device with this key: a third session of one device ends its least
    /// recently heard one, and a full table ends the quietest, as the kernel's does.
    fn place(&mut self, key: &[u8; 32]) -> usize {
        let open: Vec<usize> = (0..self.sessions.len()).filter(|i| !self.sessions[*i].closed).collect();
        let mine: Vec<usize> = open.iter().copied().filter(|i| self.sessions[*i].key == *key).collect();
        let quietest = |of: &[usize]| of.iter().copied().min_by_key(|i| self.sessions[*i].heard);
        let gone = if mine.len() >= PER_DEVICE { quietest(&mine) } else if open.len() >= SLOTS { quietest(&open) } else { None };
        if let Some(i) = gone {
            self.over(i);
        }
        (0..SLOTS).find(|slot| self.sessions.iter().all(|s| s.closed || s.slot != *slot)).expect("a place is free")
    }

    fn hello(&mut self, now: i64, d: &[u8]) -> Vec<Vec<u8>> {
        self.hellos += 1;
        // Type 1 (suite 1 implied) or type 7 (the suite named in msg1).
        let (suites, index, cookie, chunk) = match htp_hs::parse_any(d) {
            Some(Hs::Init { index, cookie, chunk }) => (false, index, cookie, chunk),
            Some(Hs::InitSuites { index, cookie, chunk }) => (true, index, cookie, chunk),
            _ => return vec![],
        };
        if self.cookie.is_some() && cookie != self.cookie {
            // Nothing is buffered and nothing is computed for a sender that has not shown where it is.
            self.reasm.remove(&index);
            return self.cookie.map(|c| htp_hs::cookie_reply(index, &c).to_vec()).into_iter().collect();
        }
        if !matches!(self.reasm.entry(index).or_insert_with(HsReasm::new).feed(chunk), Ok(Some(_))) {
            return vec![];
        }
        let reasm = self.reasm.remove(&index).unwrap();
        // An enrolled device, or any device while the pairing window is open.
        let (enrolled, open) = (self.enrolled, self.window.is_open(now));
        let (others, removed) = (self.others.clone(), self.removed.clone());
        // A removed device is a stranger again: the node answers none of its handshakes.
        let paired = |k: &[u8; 32]| (enrolled == Some(*k) || others.contains(k)) && !removed.contains(&number(enrolled, k));
        // A device is known by its handle: the key itself (suite 1), or a hash of suite and key (suite 2).
        let read = if suites {
            responder_read_msg1_suites(&self.keys, |id| enrolled.map_or(open, |_| paired(&id.handle())), reasm.message())
                .map(|(pending, id)| (pending, (Suite::P256, id.key().to_vec())))
        } else {
            responder_read_msg1_with(&self.keys, |pk| enrolled.map_or(open, |_| paired(pk)), reasm.message()).map(|pending| {
                let key = pending.initiator_identity().to_vec();
                (pending, (Suite::Ed25519, key))
            })
        };
        let Ok((pending, (suite, key))) = read else {
            self.dropped += 1;
            return vec![];
        };
        if self.enrolled.is_none() {
            // Enrolled only if the payload names the key the handshake proved, and the code redeems.
            let proved = *pending.initiator_identity();
            let Ok(enroll) = Enroll::decode(pending.payload1.as_slice()) else { return vec![] };
            if enroll.suite != suite || enroll.key != key || self.window.redeem(now, enroll.code).is_err() {
                return vec![];
            }
            (self.enrolled, self.name) = (Some(proved), enroll.name.to_string());
        }
        let proved = *pending.initiator_identity();
        let seed = 0x70 + self.sessions.len() as u8;
        let (msg2, session) = responder_write_msg2(pending, &ResponderRandomness::from_test_seeds([seed; 32], [seed + 1; 32]), b"").unwrap();
        let own = 0x00c0_ff00 + self.sessions.len() as u32;
        // Rekey is mandatory on HTP v2: an armed sender, a receiver that follows epochs.
        let mut tx = RecordTx::new(session.send.clone(), now, RekeyPolicy::DEFAULT);
        tx.arm();
        let slot = self.place(&proved);
        self.sessions.push(Sess { key: proved, own, device: index, tx, rx: session.recv.into_record_rx(), slot, heard: now, commands: 0, closed: false });
        let mut out = vec![];
        assert!(htp_hs::chunk(htp_hs::RESPONSE, index, Some(own), msg2.as_slice(), |d| {
            out.push(d.to_vec());
            true
        }));
        if core::mem::take(&mut self.spoil) {
            *out[0].last_mut().unwrap() ^= 1;
        }
        if self.pending {
            out.push(self.wait(now, self.sessions.len() - 1));
        }
        out
    }

    /// `WAIT` for the owner, sealed in session `i`.
    fn wait(&mut self, now: i64, i: usize) -> Vec<u8> {
        let s = &mut self.sessions[i];
        let mut msg = [0u8; 16];
        let n = Message::Wait(htp_wire::control::wait::OWNER).encode(&mut msg).unwrap();
        let mut d = vec![0u8; n + htp_rec::OVERHEAD];
        let len = htp_rec::seal_tx(&mut s.tx, s.device, CONTROL, &msg[..n], &mut d, now).unwrap();
        d.truncate(len);
        d
    }

    /// The node ends session `i` itself: the `CLOSE` it sends, sealed in that session.
    pub fn close(&mut self, now: i64, i: usize, why: u64) -> Vec<u8> {
        let s = &mut self.sessions[i];
        let mut msg = [0u8; 16];
        let n = Message::Close(why).encode(&mut msg).unwrap();
        let mut d = vec![0u8; n + htp_rec::OVERHEAD];
        let len = htp_rec::seal_tx(&mut s.tx, s.device, CONTROL, &msg[..n], &mut d, now).unwrap();
        d.truncate(len);
        self.over(i);
        d
    }

    /// The node's own timer: parts of answers that were not acknowledged, sent again.
    pub fn tick(&mut self, now: i64) -> Vec<Vec<u8>> {
        self.due(now).into_iter().map(|(_, d)| d).collect()
    }

    /// The same with several devices: every frame that is due, sealed in its session.
    pub fn due(&mut self, now: i64) -> Vec<(Option<usize>, Vec<u8>)> {
        let mut out = vec![];
        if self.deaf {
            return out;
        }
        let mut f = [0u8; FRAME_MAX];
        while let Some((slot, n)) = self.desk.poll(now, &self.buffer, &mut f) {
            let i = self.sessions.iter().position(|s| !s.closed && s.slot == slot).expect("the desk knows open sessions only");
            out.push((Some(i), self.seal(now, i, &f[..n])));
        }
        out
    }

    fn seal(&mut self, now: i64, i: usize, frame: &[u8]) -> Vec<u8> {
        let s = &mut self.sessions[i];
        let mut d = vec![0u8; frame.len() + htp_rec::OVERHEAD];
        let n = htp_rec::seal_tx(&mut s.tx, s.device, STORAGE, frame, &mut d, now).unwrap();
        d.truncate(n);
        d
    }

    /// When [`Node::tick`] has something to do.
    pub fn deadline(&self) -> Option<i64> {
        self.desk.deadline()
    }

    fn record(&mut self, now: i64, d: &[u8]) -> (Option<usize>, Vec<(Option<usize>, Vec<u8>)>) {
        let own = u32::from_le_bytes(d[4..8].try_into().unwrap());
        let Some(i) = self.sessions.iter().position(|s| s.own == own && !s.closed) else {
            self.dropped += 1;
            return (None, vec![]);
        };
        let s = &mut self.sessions[i];
        let mut plain = [0u8; FRAME_MAX];
        let Ok((kind, n)) = htp_rec::open_rx(&mut s.rx, own, d, &mut plain, now) else {
            self.dropped += 1;
            return (None, vec![]);
        };
        s.heard = now;
        if kind == CONTROL {
            // `CLOSE` inside the session: the slot is free, and nothing is answered.
            if matches!(Message::decode(&plain[..n]), Ok(Message::Close(_))) {
                self.closes += 1;
                self.over(i);
            }
            return (Some(i), vec![]);
        }
        if kind != STORAGE {
            return (Some(i), vec![]);
        }
        if self.pending {
            // Not confirmed by the owner: the frame is not read, and one small record says why.
            return (Some(i), vec![(Some(i), self.wait(now, i))]);
        }
        let (slot, mut out, mut reply) = (self.sessions[i].slot, vec![], [0u8; ACK]);
        let mut gone: Vec<u64> = vec![];
        match self.desk.receive(slot, now, &plain[..n], &mut self.buffer, &mut reply) {
            Ok(t) => {
                if t.reply_len > 0 {
                    out.push((Some(i), self.seal(now, i, &reply[..t.reply_len])));
                }
                if let Some((message, total)) = t.whole {
                    let (len, all);
                    (len, all, gone) = self.command(now, i, message, total);
                    self.desk.answer(slot, now, len, all).unwrap();
                }
            }
            Err(hsp_link::Error::Busy) => self.busy += 1,
            Err(_) => {}
        }
        out.extend(self.due(now));
        // The owner had a device removed: its key is forgotten and every session of it is over. (The real
        // node also says `CLOSE` reason 1 in each; this one does not.)
        let first = self.enrolled;
        for g in gone {
            self.removed.push(g);
            for i in 0..self.sessions.len() {
                if number(first, &self.sessions[i].key) == g {
                    self.over(i);
                }
            }
        }
        (Some(i), out)
    }

    /// Run the request in the buffer for session `i` and put its answer there: the message's length, the whole
    /// length, and the devices the owner had removed by it.
    fn command(&mut self, now: i64, i: usize, message: usize, total: usize) -> (usize, usize, Vec<u64>) {
        let (mut answer, mut data_out) = (vec![0u8; MSG_MAX], vec![0u8; BULK]);
        let (msg, data) = self.buffer[..total].split_at(message);
        self.sessions[i].commands += 1;
        let paired: Vec<u64> = self.enrolled.iter().chain(&self.others).map(|k| number(self.enrolled, k)).filter(|n| !self.removed.contains(n)).collect();
        let asked = core::cell::RefCell::new(vec![]);
        let grants = self.grants.lock().unwrap().clone();
        let who = Asking { device: number(self.enrolled, &self.sessions[i].key), volume: self.volume, grants: &grants, paired: &paired, removed: &asked };
        let at = now as u64 / 1000 + self.ahead.load(std::sync::atomic::Ordering::Relaxed);
        let (said, bulk) = if let Some(liar) = &mut self.liar {
            let (core, fs) = (&mut self.core, &mut self.fs);
            let mut honest = |msg: &[u8], data: &[u8]| {
                let r = core.handle(fs, &who, at, msg, data, &mut answer, &mut data_out).expect("a direct engine never waits");
                (answer[..r.len].to_vec(), data_out[..r.data].to_vec())
            };
            liar(msg, data, &mut honest)
        } else {
            let r = self.core.handle(&mut self.fs, &who, at, msg, data, &mut answer, &mut data_out).expect("a direct engine never waits");
            answer.truncate(r.len);
            data_out.truncate(r.data);
            (answer, data_out)
        };
        let all = said.len() + bulk.len();
        assert!(!said.is_empty() && all <= STREAM_MAX, "an answer the link cannot carry is not a lie, it is silence");
        self.buffer[..said.len()].copy_from_slice(&said);
        self.buffer[said.len()..all].copy_from_slice(&bulk);
        (said.len(), all, asked.into_inner())
    }
}

/// A link that loses datagrams in both directions: `lost` of every 16, by a fixed sequence.
pub struct Lossy {
    state: u32,
    lost: u32,
    pub dropped: usize,
    pub carried: usize,
}
impl Lossy {
    pub fn new(seed: u32, lost: u32) -> Lossy {
        Lossy { state: seed, lost, dropped: 0, carried: 0 }
    }
    fn draw(&mut self) -> u32 {
        self.state = self.state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.state >> 24
    }
    pub fn loses(&mut self) -> bool {
        let gone = self.draw() % 16 < self.lost;
        *(if gone { &mut self.dropped } else { &mut self.carried }) += 1;
        gone
    }
}

/// Everything the device has to send at `now`, across the lossy link and back. The answer, if it came whole.
pub fn pass(node: &mut Node, device: &mut Device, now: i64, entropy: &mut dyn EntropySource, link: &mut Lossy, request: &[u8], answer: &mut [u8]) -> Result<Option<(usize, usize)>, Error> {
    let (mut out, mut whole) = ([0u8; OUT_MAX], None);
    // The node's own timer first (an answer's parts sent again).
    let mut down = node.tick(now);
    // Then rounds, as a shell's loop makes them: send until there is nothing, take what came back, and send
    // again, since an acknowledgement opens the window for the next parts.
    loop {
        let mut up = vec![];
        while let Some(n) = device.send(now, entropy, request, &mut out)? {
            up.push(out[..n].to_vec());
        }
        for d in up {
            if !link.loses() {
                down.extend(node.datagram(now, &d));
            }
        }
        if down.is_empty() {
            return Ok(whole);
        }
        for mut back in core::mem::take(&mut down) {
            if link.loses() {
                continue;
            }
            let Ok(r) = device.receive(now, &mut back, answer, &mut out) else { continue };
            if let Event::Answer { message, total } = r.event {
                whole = Some((message, total));
            }
            if r.reply_len > 0 && !link.loses() {
                down.extend(node.datagram(now, &out[..r.reply_len].to_vec()));
            }
        }
    }
}
