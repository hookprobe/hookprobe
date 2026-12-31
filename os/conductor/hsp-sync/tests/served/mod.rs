// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the shell's tests share: a node on this machine's loopback, and folders that go away. The node is
//! `hsp-link`'s test node on the storage engine in memory; it can lie (`Served::lying`) and be listened to
//! (`Served::capture`).
#![allow(dead_code)]
use ed25519_compact::{KeyPair, Seed};
use hsp_core::Volume;
use hsp_link::device::Device;
use hsp_measure::{OsEntropy, Shell, Udp};
use hsp_sync::Config;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[path = "../../../hsp-link/tests/common/mod.rs"]
pub mod common;

/// A node with an empty volume on a loopback port, until it is dropped.
pub struct Served {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    /// Datagrams the node has taken, and the count from which it hears nothing more (a link that went down).
    pub heard: Arc<AtomicUsize>,
    pub deaf_from: Arc<AtomicUsize>,
    /// The power goes in a write or a flush of its disk ([`common::Power`]).
    pub power: Arc<common::Power>,
    /// The power goes after the node has answered this many datagrams.
    pub off_after: Arc<AtomicUsize>,
    pub ahead: Arc<std::sync::atomic::AtomicU64>,
    pub clock: Arc<std::sync::atomic::AtomicU64>,
    /// Every datagram that arrived or was sent, in order, while [`Served::capture`] is on.
    pub wire: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    /// What each device may do ([`common::Grant`]).
    pub grants: Arc<Mutex<Vec<common::Grant>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// The node's number for the device the owner paired as `paired` (1 to 4).
pub fn number_of(paired: u8) -> u64 {
    let key = |d: u8| *KeyPair::from_seed(Seed::new([d; 32])).pk;
    common::number(Some(key(1)), &key(paired))
}

impl Served {
    pub fn start() -> Served {
        Served::start_with(Volume::default(), None)
    }

    /// A node that gives the device these rights over the whole volume, and knows the time if `wall` is given.
    pub fn start_with(volume: Volume, wall: Option<u64>) -> Served {
        Served::start_as(volume, wall, None)
    }

    /// A node that lies as `liar` says ([`common::Liar`]).
    pub fn lying(liar: common::Liar) -> Served {
        Served::start_as(Volume::default(), None, Some(liar))
    }

    pub fn start_as(volume: Volume, wall: Option<u64>, liar: Option<common::Liar>) -> Served {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s = stop.clone();
        let (heard, deaf_from) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(usize::MAX)));
        let (h, d) = (heard.clone(), deaf_from.clone());
        let ahead = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let a = ahead.clone();
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (c, mut ticked) = (clock.clone(), 0);
        let wire = Arc::new(Mutex::new(None));
        let w: Arc<Mutex<Option<Vec<Vec<u8>>>>> = wire.clone();
        let grants: Arc<Mutex<Vec<common::Grant>>> = Arc::default();
        let g = grants.clone();
        let power: Arc<common::Power> = Arc::default();
        let off_after = Arc::new(AtomicUsize::new(usize::MAX));
        let (p, off) = (power.clone(), off_after.clone());
        let thread = std::thread::spawn(move || {
            let mut node = common::node_with(p);
            node.grants = g;
            node.ahead = a;
            node.enrolled = Some(*KeyPair::from_seed(Seed::new([1; 32])).pk);
            // Three more devices the owner paired: a test opens a session as one with `run_as`.
            node.others = (2..=4).map(|d| *KeyPair::from_seed(Seed::new([d; 32])).pk).collect();
            node.volume = volume;
            node.liar = liar;
            if let Some(wall) = wall {
                node.set_wall(wall);
            }
            let (t0, mut buf) = (Instant::now(), [0u8; 2048]);
            // Where each session was last heard: several devices may be there at once.
            let mut peers: Vec<Option<SocketAddr>> = vec![];
            while !s.load(Ordering::Relaxed) {
                let now = t0.elapsed().as_millis() as i64;
                let wait = node.deadline().map_or(20, |d| (d - now).clamp(1, 20));
                sock.set_read_timeout(Some(Duration::from_millis(wait as u64))).unwrap();
                let mut out: Vec<(SocketAddr, Vec<u8>)> = vec![];
                if let Ok((n, from)) = sock.recv_from(&mut buf) {
                    if let Some(all) = w.lock().unwrap().as_mut() {
                        all.push(buf[..n].to_vec());
                    }
                    if n >= 8 && h.fetch_add(1, Ordering::Relaxed) < d.load(Ordering::Relaxed) {
                        let (session, sent) = node.take(t0.elapsed().as_millis() as i64, &buf[..n]);
                        if node.lost_power() {
                            node.start_again();
                            continue;
                        }
                        peers.resize(node.sessions.len(), None);
                        if let Some(i) = session {
                            peers[i] = Some(from);
                        }
                        out.extend(sent.into_iter().map(|(to, d)| (to.map_or(from, |i| peers[i].unwrap()), d)));
                    }
                }
                out.extend(node.due(t0.elapsed().as_millis() as i64).into_iter().map(|(to, d)| (peers[to.unwrap()].unwrap(), d)));
                // The storage core's own timer, when the test moved its clock.
                let at = c.load(Ordering::Relaxed);
                if at != ticked {
                    node.core_tick(at);
                    ticked = at;
                }
                for (to, d) in out {
                    if let Some(all) = w.lock().unwrap().as_mut() {
                        all.push(d.clone());
                    }
                    sock.send_to(&d, to).unwrap();
                }
                if h.load(Ordering::Relaxed) >= off.load(Ordering::Relaxed) {
                    off.store(usize::MAX, Ordering::Relaxed);
                    node.start_again();
                }
            }
        });
        Served { addr, stop, heard, deaf_from, power, off_after, ahead, clock, wire, grants, thread: Some(thread) }
    }

    /// Keep every datagram from now on, both ways, as a listener on the network would.
    pub fn capture(&self) {
        *self.wire.lock().unwrap() = Some(vec![]);
    }

    /// The node's wall clock is `wall`, and its storage core's timer runs once at that time.
    pub fn at(&self, wall: u64) {
        self.clock.store(wall, Ordering::Relaxed);
        // The node's loop wakes every 20 ms at most; a command sent after this finds the timer run.
        std::thread::sleep(Duration::from_millis(80));
    }

    /// The node's storage clock goes `seconds` on.
    pub fn later(&self, seconds: u64) {
        self.ahead.fetch_add(seconds, Ordering::Relaxed);
    }

    /// One run of the program: a new device object, a new socket, a new session.
    pub fn run<T>(&self, f: impl FnOnce(&mut Shell<'_, '_>) -> T) -> T {
        self.run_for(60_000, f)
    }

    /// The same, with commands that give up after `command_ms`.
    pub fn run_for<T>(&self, command_ms: i64, f: impl FnOnce(&mut Shell<'_, '_>) -> T) -> T {
        // it always answers this one, so on a busy machine only the wait was too short
        self.within(60_000, 1, command_ms, f).expect("the node answers its first device")
    }

    /// The same as the device the owner paired with this number (1 to 4). `None`: the node answers none of
    /// its handshakes (it was removed).
    pub fn run_as<T>(&self, paired: u8, command_ms: i64, f: impl FnOnce(&mut Shell<'_, '_>) -> T) -> Option<T> {
        // The handshake is sent again after 1, 3 and 7 s: a busy machine needs more than one of these.
        self.within(10_000, paired, command_ms, f)
    }

    fn within<T>(&self, connect_ms: i64, paired: u8, command_ms: i64, f: impl FnOnce(&mut Shell<'_, '_>) -> T) -> Option<T> {
        let id = KeyPair::from_seed(Seed::new([paired; 32]));
        let keys = common::node().keys.public();
        let mut device = Device::new(&id, &keys);
        let mut link = Udp::open(self.addr).unwrap();
        let mut entropy = OsEntropy::open().unwrap();
        let mut shell = Shell::new(&mut device, &mut link, &mut entropy, command_ms);
        shell.connect(connect_ms).ok()?;
        Some(f(&mut shell))
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A folder of this test, empty, removed when dropped.
pub struct Dir(pub PathBuf);
impl Dir {
    pub fn new(name: &str) -> Dir {
        // Tests run as threads of one process: the count keeps two that pick the same name apart.
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let n = MADE.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("hsp-sync-test-{}-{n}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    pub fn write(&self, name: &str, bytes: &[u8]) {
        let p = self.0.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }
    /// Give the file this date, in seconds since 1970 and the nanoseconds after them.
    pub fn date(&self, name: &str, secs: i64, nanos: u32) {
        let whole = std::time::Duration::from_secs(secs.unsigned_abs());
        let t = if secs < 0 { std::time::UNIX_EPOCH - whole } else { std::time::UNIX_EPOCH + whole };
        let f = std::fs::OpenOptions::new().write(true).open(self.0.join(name)).unwrap();
        f.set_modified(t + std::time::Duration::from_nanos(nanos.into())).unwrap();
    }
    pub fn dated(&self, name: &str) -> std::time::SystemTime {
        std::fs::metadata(self.0.join(name)).unwrap().modified().unwrap()
    }
    pub fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(name)).unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub const NODE: [u8; 32] = [7; 32];

/// Chunks of 64 blocks (256 kB sealed), 16 blocks a command.
pub fn cfg(state: &Path) -> Config<'_> {
    // A file just written is read by the next run too; a minute later it need not be. So every test here runs with
    // files that are not read again.
    hsp_sync::reading::clock_ahead(60);
    Config { state, namespace: 1, node: NODE, chunk_blocks: 64, window: 16, mass: 0, full: false }
}

pub fn entropy() -> OsEntropy {
    OsEntropy::open().unwrap()
}

pub fn big() -> Vec<u8> {
    (0..700_000u32).map(|i| i.wrapping_mul(2_246_822_519).to_le_bytes()[2]).collect()
}
