// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The shell against a node on this machine's loopback: real UDP sockets, real files, and the node
//! `hsp-link`'s tests play, on the storage engine in memory. Every run is a new session, as a new start of
//! the program would be; what carries over is the state folder.
use ed25519_compact::{KeyPair, Seed};
use hsp_client::Finding;
use hsp_link::device::Device;
use hsp_measure::{OsEntropy, Shell, Udp};
use hsp_client::keys::{checkpoint, envelope, Entry, Keys, Kind, Roster, CHECKPOINT, ENTRY};
use hsp_client::seal::Key;
use hsp_sync::members::{admit, enrol, join, list, new_recovery, overwrite, recover, repair, request, revoke, CHECKPOINTS, KEYRING, LINKS, ROSTER};
use hsp_core::Volume;
use hsp_sync::{check, check_with, drop_snapshot, init, kept, late_after, pull, pull_snapshot, push, snapshot_files, verify_snapshot, Since, put_back, read, remove, restore, schedule, schedule_kept, set_limit, stale, Stale, CLOCKS_APART, set_schedule, snapshot, snapshots, usage, verify, Config, Kept, Restored, Sched, Shot};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "../../hsp-link/tests/common/mod.rs"]
mod common;

/// A node with an empty volume on a loopback port, until it is dropped.
struct Served {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    /// Datagrams the node has taken, and the count from which it hears nothing more (a link that went down).
    heard: Arc<AtomicUsize>,
    deaf_from: Arc<AtomicUsize>,
    ahead: Arc<std::sync::atomic::AtomicU64>,
    clock: Arc<std::sync::atomic::AtomicU64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Served {
    fn start() -> Served {
        Served::start_with(Volume::default(), None)
    }

    /// A node that gives the device these rights over the whole volume, and knows the time if `wall` is given.
    fn start_with(volume: Volume, wall: Option<u64>) -> Served {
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
        let thread = std::thread::spawn(move || {
            let mut node = common::node();
            node.ahead = a;
            node.enrolled = Some(*KeyPair::from_seed(Seed::new([1; 32])).pk);
            // Three more devices the owner paired: a test opens a session as one with `run_as`.
            node.others = (2..=4).map(|d| *KeyPair::from_seed(Seed::new([d; 32])).pk).collect();
            node.volume = volume;
            if let Some(wall) = wall {
                node.set_wall(wall);
            }
            let (t0, mut buf, mut peer) = (Instant::now(), [0u8; 2048], None);
            while !s.load(Ordering::Relaxed) {
                let now = t0.elapsed().as_millis() as i64;
                let wait = node.deadline().map_or(20, |d| (d - now).clamp(1, 20));
                sock.set_read_timeout(Some(Duration::from_millis(wait as u64))).unwrap();
                let mut out = vec![];
                if let Ok((n, from)) = sock.recv_from(&mut buf) {
                    peer = Some(from);
                    if n >= 8 && h.fetch_add(1, Ordering::Relaxed) < d.load(Ordering::Relaxed) {
                        out = node.datagram(t0.elapsed().as_millis() as i64, &buf[..n]);
                    }
                }
                out.extend(node.tick(t0.elapsed().as_millis() as i64));
                // The storage core's own timer, when the test moved its clock.
                let at = c.load(Ordering::Relaxed);
                if at != ticked {
                    node.core_tick(at);
                    ticked = at;
                }
                if let Some(p) = peer {
                    for d in out {
                        sock.send_to(&d, p).unwrap();
                    }
                }
            }
        });
        Served { addr, stop, heard, deaf_from, ahead, clock, thread: Some(thread) }
    }

    /// The node's wall clock is `wall`, and its storage core's timer runs once at that time.
    fn at(&self, wall: u64) {
        self.clock.store(wall, Ordering::Relaxed);
        // The node's loop wakes every 20 ms at most; a command sent after this finds the timer run.
        std::thread::sleep(Duration::from_millis(80));
    }

    /// The node's storage clock goes `seconds` on.
    fn later(&self, seconds: u64) {
        self.ahead.fetch_add(seconds, Ordering::Relaxed);
    }

    /// One run of the program: a new device object, a new socket, a new session.
    fn run<T>(&self, f: impl FnOnce(&mut Shell<'_, '_>) -> T) -> T {
        self.run_for(60_000, f)
    }

    /// The same, with commands that give up after `command_ms`.
    fn run_for<T>(&self, command_ms: i64, f: impl FnOnce(&mut Shell<'_, '_>) -> T) -> T {
        self.run_as(1, command_ms, f).expect("the node answers its first device")
    }

    /// The same as the device the owner paired with this number (1 to 4). `None`: the node answers none of
    /// its handshakes (it was removed).
    fn run_as<T>(&self, paired: u8, command_ms: i64, f: impl FnOnce(&mut Shell<'_, '_>) -> T) -> Option<T> {
        let id = KeyPair::from_seed(Seed::new([paired; 32]));
        let keys = common::node().keys.public();
        let mut device = Device::new(&id, &keys);
        let mut link = Udp::open(self.addr).unwrap();
        let mut entropy = OsEntropy::open().unwrap();
        let mut shell = Shell::new(&mut device, &mut link, &mut entropy, command_ms);
        shell.connect(if paired == 1 { 10_000 } else { 1500 }).ok()?;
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
struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Dir {
        // Tests run as threads of one process: the count keeps two that pick the same name apart.
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let n = MADE.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("hsp-sync-test-{}-{n}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn write(&self, name: &str, bytes: &[u8]) {
        let p = self.0.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }
    fn read(&self, name: &str) -> Vec<u8> {
        std::fs::read(self.0.join(name)).unwrap()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const NODE: [u8; 32] = [7; 32];

/// Chunks of 64 blocks (256 kB sealed), 16 blocks a command.
fn cfg(state: &Path) -> Config<'_> {
    Config { state, namespace: 1, node: NODE, chunk_blocks: 64, window: 16, mass: 0 }
}

fn entropy() -> OsEntropy {
    OsEntropy::open().unwrap()
}

fn big() -> Vec<u8> {
    (0..700_000u32).map(|i| i.wrapping_mul(2_246_822_519).to_le_bytes()[2]).collect()
}

#[test]
fn a_folder_goes_up_sealed_and_comes_back_with_nothing_but_the_key() {
    let node = Served::start();
    let (state, folder) = (Dir::new("a-state"), Dir::new("a-folder"));
    init(&state.0, &mut entropy()).unwrap();
    assert!(init(&state.0, &mut entropy()).is_err(), "a key is never drawn over another");
    folder.write("notes.txt", b"the first text");
    folder.write("empty", b"");
    folder.write("films/big.bin", &big());

    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    // In the order of the names; 700,000 bytes are three chunks.
    assert_eq!(p.stored, [("empty".into(), 1, 1, 0), ("films/big.bin".into(), 2, 1, 700_000), ("notes.txt".into(), 3, 1, 14)]);
    assert_eq!((p.same, p.skipped.len(), p.checked.findings.len()), (0, 0, 0));
    // Nothing changed: nothing goes up, and the listing agrees with the index file.
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.same, p.checked.objects, p.checked.findings.len()), (0, 3, 3, 0));
    // One file changes: it alone goes up, as the next generation.
    folder.write("notes.txt", b"the second text, longer");
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored, p.same), (vec![("notes.txt".into(), 3, 2, 23)], 2));
    let root = p.checked.newest;

    // Another machine with the key and nothing else: the names come from the manifests.
    let (other, out) = (Dir::new("a-other"), Dir::new("a-out"));
    std::fs::copy(state.0.join("key"), other.0.join("key")).unwrap();
    let got = node.run(|s| pull(s, &cfg(&other.0), &out.0)).unwrap();
    assert_eq!(got.files, [("empty".into(), 1, 1, 0), ("films/big.bin".into(), 2, 1, 700_000), ("notes.txt".into(), 3, 2, 23)]);
    assert_eq!(got.checked.findings, [Finding::New { object: 1, generation: 1 }, Finding::New { object: 2, generation: 1 }, Finding::New { object: 3, generation: 2 }]);
    assert!(got.refused.is_empty() && got.checked.newest >= root);
    assert!(out.read("films/big.bin") == big() && out.read("empty").is_empty());
    assert_eq!(out.read("notes.txt"), b"the second text, longer");
    assert!(!out.0.join(".hsp-sync.partial").exists());

    // Another key: every object is refused, and no file appears.
    let (stranger, none) = (Dir::new("a-stranger"), Dir::new("a-none"));
    init(&stranger.0, &mut entropy()).unwrap();
    let got = node.run(|s| pull(s, &cfg(&stranger.0), &none.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (0, 3));
    assert_eq!(std::fs::read_dir(&none.0).unwrap().count(), 0);
}

#[test]
fn a_node_back_on_an_empty_disk_is_refused_by_the_next_run() {
    let (state, folder, out) = (Dir::new("b-state"), Dir::new("b-folder"), Dir::new("b-out"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("one", b"one");
    folder.write("two", b"two");
    {
        let node = Served::start();
        let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
        assert_eq!(p.stored.len(), 2);
    }
    let index = std::fs::read(state.0.join("index")).unwrap();
    // The same node's keys on a volume that has seen none of it: a lower root generation.
    let node = Served::start();
    folder.write("three", b"three");
    let refused = |e: String| assert!(e.contains("an older state of its disk"), "{e}");
    refused(node.run(|s| check(s, &cfg(&state.0), false)).unwrap_err());
    refused(node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap_err());
    refused(node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap_err());
    // Nothing was taken, nothing forgotten, nothing written.
    assert_eq!(std::fs::read(state.0.join("index")).unwrap(), index);
    assert_eq!(std::fs::read_dir(&out.0).map(Iterator::count).unwrap_or(0), 0);
    // A damaged index file is not replaced by an empty one.
    let mut damaged = index.clone();
    damaged[40] ^= 1;
    std::fs::write(state.0.join("index"), &damaged).unwrap();
    assert!(node.run(|s| check(s, &cfg(&state.0), false)).unwrap_err().contains("damaged"));
    // Nor is another node's index taken for this node's.
    std::fs::write(state.0.join("index"), &index).unwrap();
    let other = Config { node: [8; 32], ..cfg(&state.0) };
    assert!(node.run(|s| check(s, &other, false)).unwrap_err().contains("another node"));
}

#[test]
fn what_another_device_stored_is_not_written_over() {
    let node = Served::start();
    let (mine, theirs, folder, other) = (Dir::new("c-mine"), Dir::new("c-theirs"), Dir::new("c-folder"), Dir::new("c-other"));
    init(&mine.0, &mut entropy()).unwrap();
    folder.write("plan.txt", b"as both devices have it");
    node.run(|s| push(s, &cfg(&mine.0), &folder.0, &mut entropy())).unwrap();
    // A second device that began from the same state changes the file and stores it.
    for f in ["key", "index", "table"] {
        std::fs::copy(mine.0.join(f), theirs.0.join(f)).unwrap();
    }
    other.write("plan.txt", b"as the second device changed it");
    let p = node.run(|s| push(s, &cfg(&theirs.0), &other.0, &mut entropy())).unwrap();
    assert_eq!(p.stored, [("plan.txt".into(), 1, 2, 31)]);
    // The first device changed it too. Its listing shows the newer generation, and its file stays where it is.
    folder.write("plan.txt", b"as the first device changed it");
    let p = node.run(|s| push(s, &cfg(&mine.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(p.checked.findings, [Finding::Newer { object: 1, known: 1, answered: 2 }]);
    assert!(p.stored.is_empty() && p.skipped.len() == 1 && p.skipped[0].1.contains("another device stored generation 2"), "{:?}", p.skipped);
    // And again in the next run, when the listing has nothing new to say.
    let p = node.run(|s| push(s, &cfg(&mine.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.checked.findings.is_empty() && p.stored.is_empty() && p.skipped.len() == 1);
    // What the node holds is the second device's.
    let out = Dir::new("c-out");
    node.run(|s| pull(s, &cfg(&mine.0), &out.0)).unwrap();
    assert_eq!(out.read("plan.txt"), b"as the second device changed it");
}

#[test]
fn a_file_is_removed_by_name_and_its_number_is_not_used_again() {
    let node = Served::start();
    let (mine, theirs, folder) = (Dir::new("d-mine"), Dir::new("d-theirs"), Dir::new("d-folder"));
    init(&mine.0, &mut entropy()).unwrap();
    folder.write("keep", b"kept");
    folder.write("old", b"to be removed");
    let p = node.run(|s| push(s, &cfg(&mine.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(p.stored.iter().map(|f| (f.0.as_str(), f.1)).collect::<Vec<_>>(), [("keep", 1), ("old", 2)]);
    let root = p.checked.newest;
    // A second device knows both.
    for f in ["key", "index", "table"] {
        std::fs::copy(mine.0.join(f), theirs.0.join(f)).unwrap();
    }
    // A name never stored is an error and removes nothing.
    assert!(node.run(|s| remove(s, &cfg(&mine.0), "never")).unwrap_err().contains("no file of that name"));
    assert_eq!(node.run(|s| remove(s, &cfg(&mine.0), "old")), Ok((2, 1)));
    // The index forgot it and holds the root the delete answered; the next listing agrees.
    let c = node.run(|s| check(s, &cfg(&mine.0), false)).unwrap();
    assert_eq!((c.findings.len(), c.objects), (0, 1));
    assert!(c.newest > root);
    assert!(node.run(|s| remove(s, &cfg(&mine.0), "old")).is_err(), "it is not in the table any more");
    // The file is still in the folder, so the next push stores it again: as a new object, not as number 2.
    let p = node.run(|s| push(s, &cfg(&mine.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(p.stored, [("old".into(), 3, 1, 13)]);
    // The second device is told object 2 is gone and keeps its generation until its owner accepts; it takes 3.
    let c = node.run(|s| check(s, &cfg(&theirs.0), false)).unwrap();
    assert_eq!(c.findings, [Finding::Gone { object: 2, known: 1 }, Finding::New { object: 3, generation: 1 }]);
    assert_eq!(c.open(), 1);
    // It cannot remove what it is told is gone, nor a version it did not store.
    assert!(node.run(|s| remove(s, &cfg(&theirs.0), "old")).unwrap_err().contains("the owner decides first"));
    let c = node.run(|s| check(s, &cfg(&theirs.0), true)).unwrap();
    assert_eq!((c.findings.len(), c.objects), (0, 2));
    let other = Dir::new("d-other");
    other.write("keep", b"kept, and changed by the first device");
    node.run(|s| push(s, &cfg(&mine.0), &other.0, &mut entropy())).unwrap();
    assert!(node.run(|s| remove(s, &cfg(&theirs.0), "keep")).unwrap_err().contains("not removed unseen"));
}

#[test]
fn a_file_written_while_it_goes_up_is_not_committed_and_goes_up_once_it_rests() {
    let node = Served::start();
    let (state, folder) = (Dir::new("e-state"), Dir::new("e-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("log.bin", &big());
    folder.write("still.txt", b"not touched");

    // Another program appends to the file for as long as the run lasts.
    let (stop, path) = (Arc::new(AtomicBool::new(false)), folder.0.join("log.bin"));
    let s = stop.clone();
    let writer = std::thread::spawn(move || {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
        while !s.load(Ordering::Relaxed) {
            f.write_all(b"one more line\n").unwrap();
            std::thread::sleep(Duration::from_millis(1));
        }
    });
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    // The file at rest is stored, the other is named and nothing of it is committed.
    assert_eq!(p.stored, [("still.txt".into(), 2, 1, 11)]);
    assert_eq!(p.skipped.len(), 1);
    assert!(p.skipped[0].0 == "log.bin" && p.skipped[0].1.contains("written while it was read"), "{:?}", p.skipped);
    assert_eq!(node.run(|s| check(s, &cfg(&state.0), false)).unwrap().objects, 1);

    // At rest it goes up, under a number of its own, and comes back as the bytes it then has.
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    let len = folder.read("log.bin").len() as u64;
    assert_eq!((p.stored.len(), p.same, p.skipped.len()), (1, 1, 0));
    assert_eq!((p.stored[0].0.as_str(), p.stored[0].2, p.stored[0].3), ("log.bin", 1, len));
    let out = Dir::new("e-out");
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (2, 0));
    assert!(out.read("log.bin") == folder.read("log.bin"));
}

#[test]
fn a_second_pull_fetches_only_what_changed_or_is_no_longer_the_file_it_wrote() {
    let node = Served::start();
    let (state, folder, out) = (Dir::new("f-state"), Dir::new("f-folder"), Dir::new("f-out"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("a.txt", b"first");
    folder.write("b/big.bin", &big());
    folder.write("c.txt", b"third");
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.same, got.refused.len()), (3, 0, 0));

    // Nothing changed: nothing is fetched.
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.same, got.refused.len()), (0, 3, 0));

    // One object has a new generation, one fetched file was changed here, one was deleted here.
    folder.write("a.txt", b"first, again");
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    out.write("b/big.bin", b"overwritten on this machine");
    std::fs::remove_file(out.0.join("c.txt")).unwrap();
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.same, got.refused.len()), (3, 0, 0));
    assert_eq!(out.read("a.txt"), b"first, again");
    assert!(out.read("b/big.bin") == big());
    assert_eq!(out.read("c.txt"), b"third");
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.same), (0, 3));

    // Another folder has none of the files: all are fetched, whatever the state says.
    let other = Dir::new("f-other");
    let got = node.run(|s| pull(s, &cfg(&state.0), &other.0)).unwrap();
    assert_eq!((got.files.len(), got.same), (3, 0));
}

#[test]
fn an_upload_the_link_ended_is_taken_up_again_by_the_next_run() {
    let node = Served::start();
    let (state, folder) = (Dir::new("g-state"), Dir::new("g-folder"));
    init(&state.0, &mut entropy()).unwrap();

    // What a whole upload of these bytes costs in datagrams, for the comparison below.
    folder.write("ref.bin", &big());
    let before = node.heard.load(Ordering::Relaxed);
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    let whole = node.heard.load(Ordering::Relaxed) - before;
    assert!(!state.0.join("pending").exists(), "nothing is left to take up after a run that ended");

    // The link goes down two thirds of the way through the next file.
    folder.write("film.bin", &big());
    node.deaf_from.store(node.heard.load(Ordering::Relaxed) + whole * 2 / 3, Ordering::Relaxed);
    let cut = node.run_for(1_500, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy()));
    assert!(cut.is_err(), "{cut:?}");
    assert!(state.0.join("pending").exists());
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(state.0.join("pending")).unwrap().permissions()) & 0o777, 0o600);

    // The link is back. Nothing of the file is committed; the same transfer goes on, and less is sent than a
    // whole upload.
    node.deaf_from.store(usize::MAX, Ordering::Relaxed);
    assert_eq!(node.run(|s| check(s, &cfg(&state.0), false)).unwrap().objects, 1);
    let before = node.heard.load(Ordering::Relaxed);
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    let rest = node.heard.load(Ordering::Relaxed) - before;
    assert_eq!((p.stored.len(), p.resumed, p.same, p.skipped.len()), (1, 1, 1, 0), "{p:?}");
    assert_eq!((p.stored[0].0.as_str(), p.stored[0].1, p.stored[0].2), ("film.bin", 2, 1));
    assert!(rest * 4 < whole * 3, "{rest} datagrams against {whole} for a whole upload");
    assert!(!state.0.join("pending").exists());
    let out = Dir::new("g-out");
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (2, 0));
    assert!(out.read("film.bin") == big());

    // A file that changed after its upload was cut is not taken up again: it goes up whole, under a new key.
    folder.write("late.bin", &big());
    node.deaf_from.store(node.heard.load(Ordering::Relaxed) + whole * 2 / 3, Ordering::Relaxed);
    assert!(node.run_for(1_500, |s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).is_err());
    node.deaf_from.store(usize::MAX, Ordering::Relaxed);
    let mut other = big();
    other[5] ^= 1;
    folder.write("late.bin", &other);
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.resumed, p.skipped.len()), (1, 0, 0), "{p:?}");
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert_eq!(got.refused.len(), 0);
    assert!(out.read("late.bin") == other);
}

#[test]
fn a_download_the_link_ended_is_taken_up_again_by_the_next_run() {
    let node = Served::start();
    let (state, folder, out) = (Dir::new("h-state"), Dir::new("h-folder"), Dir::new("h-out"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("film.bin", &big());
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();

    // What a whole download costs in datagrams the node hears (requests and acknowledgements).
    let scratch = Dir::new("h-scratch");
    let before = node.heard.load(Ordering::Relaxed);
    node.run(|s| pull(s, &cfg(&state.0), &scratch.0)).unwrap();
    let whole = node.heard.load(Ordering::Relaxed) - before;

    // The link goes down two thirds of the way through.
    node.deaf_from.store(node.heard.load(Ordering::Relaxed) + whole * 2 / 3, Ordering::Relaxed);
    let cut = node.run_for(1_500, |s| pull(s, &cfg(&state.0), &out.0));
    assert!(cut.is_err(), "{cut:?}");
    assert!(state.0.join("fetching").exists() && out.0.join(".hsp-sync.partial").exists());
    assert!(!out.0.join("film.bin").exists(), "a file takes its name only when it is whole");

    // The link is back: the rest is fetched, and the file is whole.
    node.deaf_from.store(usize::MAX, Ordering::Relaxed);
    let before = node.heard.load(Ordering::Relaxed);
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    let rest = node.heard.load(Ordering::Relaxed) - before;
    assert_eq!((got.files.len(), got.resumed, got.refused.len()), (1, 1, 0), "{got:?}");
    assert!(rest * 4 < whole * 3, "{rest} datagrams against {whole} for a whole download");
    assert!(out.read("film.bin") == big());
    assert!(!state.0.join("fetching").exists() && !out.0.join(".hsp-sync.partial").exists());

    // A side file that is not the object's chunks: the object is fetched whole, and the file is right.
    let bad = Dir::new("h-bad");
    node.deaf_from.store(node.heard.load(Ordering::Relaxed) + whole * 2 / 3, Ordering::Relaxed);
    assert!(node.run_for(1_500, |s| pull(s, &cfg(&state.0), &bad.0)).is_err());
    node.deaf_from.store(usize::MAX, Ordering::Relaxed);
    let mut side = bad.read(".hsp-sync.partial");
    side[9] ^= 1;
    bad.write(".hsp-sync.partial", &side);
    let got = node.run(|s| pull(s, &cfg(&state.0), &bad.0)).unwrap();
    assert_eq!((got.files.len(), got.resumed, got.refused.len()), (1, 0, 0), "{got:?}");
    assert!(bad.read("film.bin") == big());

    // The object written between the two runs: what is held is of another version, and it is fetched anew.
    let late = Dir::new("h-late");
    node.deaf_from.store(node.heard.load(Ordering::Relaxed) + whole * 2 / 3, Ordering::Relaxed);
    assert!(node.run_for(1_500, |s| pull(s, &cfg(&state.0), &late.0)).is_err());
    node.deaf_from.store(usize::MAX, Ordering::Relaxed);
    let mut other = big();
    other[700] ^= 1;
    folder.write("film.bin", &other);
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    let got = node.run(|s| pull(s, &cfg(&state.0), &late.0)).unwrap();
    assert_eq!((got.files.len(), got.resumed, got.refused.len()), (1, 0, 0), "{got:?}");
    assert!(late.read("film.bin") == other);
}

/// Seen on the bench (2026-12-24): a store that also held objects under other keys. Each was refused ahead of
/// the object the download had stopped in, and took the side file with it.
#[test]
fn a_download_is_taken_up_again_when_an_object_before_it_is_refused() {
    let node = Served::start();
    let (other, state, folder, out) = (Dir::new("n-other"), Dir::new("n-state"), Dir::new("n-folder"), Dir::new("n-out"));
    // Object 1 is stored under a key this state does not hold.
    init(&other.0, &mut entropy()).unwrap();
    folder.write("theirs.txt", b"under another key");
    node.run(|s| push(s, &cfg(&other.0), &folder.0, &mut entropy())).unwrap();
    std::fs::remove_file(folder.0.join("theirs.txt")).unwrap();
    init(&state.0, &mut entropy()).unwrap();
    folder.write("film.bin", &big());
    let stored = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert!(stored.stored.len() == 1 && stored.stored[0].1 > 1, "{stored:?}");

    let scratch = Dir::new("n-scratch");
    let before = node.heard.load(Ordering::Relaxed);
    let got = node.run(|s| pull(s, &cfg(&state.0), &scratch.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (1, 1), "{got:?}");
    let whole = node.heard.load(Ordering::Relaxed) - before;

    node.deaf_from.store(node.heard.load(Ordering::Relaxed) + whole * 2 / 3, Ordering::Relaxed);
    assert!(node.run_for(1_500, |s| pull(s, &cfg(&state.0), &out.0)).is_err());
    assert!(state.0.join("fetching").exists() && out.0.join(".hsp-sync.partial").exists());
    node.deaf_from.store(usize::MAX, Ordering::Relaxed);
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.resumed, got.refused.len()), (1, 1, 1), "{got:?}");
    assert!(out.read("film.bin") == big());
    assert!(!state.0.join("fetching").exists() && !out.0.join(".hsp-sync.partial").exists());
}

#[test]
fn a_second_device_joins_with_its_own_keys_and_reads_what_the_first_stored() {
    let node = Served::start();
    let (first, second, third) = (Dir::new("j-first"), Dir::new("j-second"), Dir::new("j-third"));
    let (folder, out) = (Dir::new("j-folder"), Dir::new("j-out"));
    init(&first.0, &mut entropy()).unwrap();
    folder.write("plan.txt", b"what the first device stored");
    node.run(|s| push(s, &cfg(&first.0), &folder.0, &mut entropy())).unwrap();

    // The first device makes the roster and is shown the recovery key once. Not twice.
    let enrolled = node.run(|s| enrol(s, &cfg(&first.0), &mut entropy())).unwrap();
    assert_eq!((enrolled.recovery.len(), enrolled.fingerprint.len()), (65, 19));
    assert!(hsp_client::keys::recovery_from_text(enrolled.recovery.as_bytes()).is_some());
    assert!(node.run(|s| enrol(s, &cfg(&first.0), &mut entropy())).err().unwrap().contains("a roster already"));

    // A new device draws its keys. Until it is admitted it gets nothing, and it holds no namespace key.
    let (keys, fingerprint) = request(&second.0, &mut entropy()).unwrap();
    assert!(!second.0.join("key").exists());
    assert!(node.run(|s| join(s, &cfg(&second.0))).unwrap_err().contains("not on the roster"));
    assert!(node.run(|s| pull(s, &cfg(&second.0), &out.0)).is_err());

    // The first device admits it, given the fingerprint read from the new device. Another fingerprint, or
    // another device's keys under this fingerprint, adds nothing.
    let (other_keys, other_fingerprint) = request(&third.0, &mut entropy()).unwrap();
    assert!(node.run(|s| admit(s, &cfg(&first.0), &keys, &other_fingerprint, &mut entropy())).unwrap_err().contains("fingerprint"));
    assert!(node.run(|s| admit(s, &cfg(&first.0), &other_keys, &fingerprint, &mut entropy())).unwrap_err().contains("fingerprint"));
    assert_eq!(node.run(|s| admit(s, &cfg(&first.0), &keys, &fingerprint.to_lowercase(), &mut entropy())), Ok(2));
    assert!(node.run(|s| admit(s, &cfg(&first.0), &keys, &fingerprint, &mut entropy())).unwrap_err().contains("a member already"));

    // It joins: the key reaches it through the node, which never held it, and it reads the first device's file.
    assert_eq!(node.run(|s| join(s, &cfg(&second.0))), Ok(2));
    assert!(std::fs::read_to_string(second.0.join("key")).unwrap().ends_with(&std::fs::read_to_string(first.0.join("key")).unwrap()), "the same key, by its epoch");
    assert_ne!(std::fs::read(second.0.join("device")).unwrap(), std::fs::read(first.0.join("device")).unwrap());
    #[cfg(unix)]
    for f in ["key", "device"] {
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(second.0.join(f)).unwrap().permissions()) & 0o777, 0o600, "{f}");
    }
    let got = node.run(|s| pull(s, &cfg(&second.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (1, 0), "the roster and the envelopes are not files: {got:?}");
    assert_eq!(out.read("plan.txt"), b"what the first device stored");

    // And it stores: its new file takes the next file number, not one beside the records, and the first reads it.
    let theirs = Dir::new("j-theirs");
    theirs.write("plan.txt", b"what the first device stored");
    theirs.write("reply.txt", b"what the second device stored");
    let p = node.run(|s| push(s, &cfg(&second.0), &theirs.0, &mut entropy())).unwrap();
    assert_eq!(p.stored.iter().map(|f| (f.0.as_str(), f.1)).collect::<Vec<_>>(), [("reply.txt", 2)], "{p:?}");
    let back = Dir::new("j-back");
    node.run(|s| pull(s, &cfg(&first.0), &back.0)).unwrap();
    assert_eq!(back.read("reply.txt"), b"what the second device stored");

    // The third device was never admitted: it is not on the roster and no envelope is its own.
    assert!(node.run(|s| join(s, &cfg(&third.0))).unwrap_err().contains("not on the roster"));
    // A device that saw the roster refuses one that does not pass through what it saw.
    std::fs::write(first.0.join("roster"), format!("3\t{}\n", "ab".repeat(32))).unwrap();
    assert!(node.run(|s| admit(s, &cfg(&first.0), &other_keys, &other_fingerprint, &mut entropy())).unwrap_err().contains("cut short or replaced"));
}

#[test]
fn a_revoked_device_reads_nothing_new_and_the_recovery_key_brings_a_device_back() {
    let node = Served::start();
    let (a, b, c, d) = (Dir::new("k-a"), Dir::new("k-b"), Dir::new("k-c"), Dir::new("k-d"));
    let folder = Dir::new("k-folder");
    init(&a.0, &mut entropy()).unwrap();
    folder.write("before.txt", b"stored before the revocation");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    let recovery = node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap().recovery;
    let mut prints = vec![];
    for state in [&b, &c] {
        let (keys, fingerprint) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
        node.run(|s| join(s, &cfg(&state.0))).unwrap();
        prints.push(fingerprint);
    }
    let out_c = Dir::new("k-out-c");
    assert_eq!(node.run(|s| pull(s, &cfg(&c.0), &out_c.0)).unwrap().files.len(), 1);

    // Three devices and the recovery key. Nobody has signed a root yet: nothing was stored since.
    let members = node.run(|s| list(s, &cfg(&a.0))).unwrap();
    assert_eq!((members.len(), members.iter().filter(|m| m.recovery).count(), members.iter().filter(|m| m.this_device).count()), (4, 1, 1));
    assert!(members.iter().all(|m| m.saw.is_none()));

    // The first device revokes the third. What it may not: an unknown fingerprint, and itself.
    assert!(node.run(|s| revoke(s, &cfg(&a.0), "AAAA-AAAA-AAAA-AAAA", &mut entropy())).unwrap_err().contains("no device"));
    let mine = members.iter().find(|m| m.this_device).unwrap().fingerprint.clone();
    assert!(node.run(|s| revoke(s, &cfg(&a.0), &mine, &mut entropy())).unwrap_err().contains("does not revoke itself"));
    assert_eq!(node.run(|s| revoke(s, &cfg(&a.0), &prints[1], &mut entropy())), Ok((2, 2)));
    folder.write("after.txt", b"stored after the revocation");
    let p = node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.same), (1, 1));

    // The second device's next run takes the new key by itself, and reads both files.
    let out_b = Dir::new("k-out-b");
    let got = node.run(|s| pull(s, &cfg(&b.0), &out_b.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (2, 0), "{got:?}");
    assert_eq!(out_b.read("after.txt"), b"stored after the revocation");
    assert_eq!(std::fs::read_to_string(b.0.join("key")).unwrap().lines().count(), 2);
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(b.0.join("key")).unwrap().permissions()) & 0o777, 0o600);
    // It stores under the new epoch, and the first reads that.
    let theirs = Dir::new("k-theirs");
    theirs.write("reply.txt", b"from the second device");
    node.run(|s| push(s, &cfg(&b.0), &theirs.0, &mut entropy())).unwrap();
    let out_a = Dir::new("k-out-a");
    node.run(|s| pull(s, &cfg(&a.0), &out_a.0)).unwrap();
    assert_eq!(out_a.read("reply.txt"), b"from the second device");

    // The revoked device's next run stops: it is told so, takes no key, and writes nothing.
    for _ in 0..2 {
        assert!(node.run(|s| pull(s, &cfg(&c.0), &out_c.0)).unwrap_err().contains("revoked"));
        assert!(node.run(|s| push(s, &cfg(&c.0), &folder.0, &mut entropy())).unwrap_err().contains("revoked"));
    }
    assert_eq!(std::fs::read_to_string(c.0.join("key")).unwrap().lines().count(), 1);
    assert!(!out_c.0.join("after.txt").exists());
    // And with the roster check taken out of its way, the key it has opens nothing stored since.
    std::fs::remove_file(c.0.join("roster")).unwrap();
    let got = node.run(|s| pull(s, &cfg(&c.0), &out_c.0)).unwrap();
    assert_eq!(got.files.len(), 0, "{got:?}");
    assert_eq!(got.refused.len(), 2);
    assert!(got.refused.iter().all(|r| r.1.contains("epoch this device does not hold")));

    // Both devices that stored have signed what they saw; the recovery key and nobody else has not.
    let members = node.run(|s| list(s, &cfg(&a.0))).unwrap();
    assert_eq!(members.len(), 3);
    assert_eq!(members.iter().filter(|m| m.saw.is_some()).count(), 2);
    assert!(members.iter().all(|m| m.recovery == m.saw.is_none()));
    assert_eq!(node.run(|s| check(s, &cfg(&b.0), false)).unwrap().behind, None);

    // Every device is lost. A new one, and the 65 characters the owner wrote down.
    let (_, _) = request(&d.0, &mut entropy()).unwrap();
    let mut wrong = recovery.clone().into_bytes();
    wrong[0] = if wrong[0] == b'A' { b'B' } else { b'A' };
    assert!(node.run(|s| recover(s, &cfg(&d.0), std::str::from_utf8(&wrong).unwrap(), &mut entropy())).unwrap_err().contains("not a recovery key"));
    let other = String::from_utf8(hsp_client::keys::recovery_text(&[5; 32]).to_vec()).unwrap();
    assert!(node.run(|s| recover(s, &cfg(&d.0), &other, &mut entropy())).unwrap_err().contains("does not name this recovery key"));
    assert_eq!(node.run(|s| recover(s, &cfg(&d.0), &recovery.to_lowercase(), &mut entropy())), Ok((3, 2)));
    let out_d = Dir::new("k-out-d");
    let got = node.run(|s| pull(s, &cfg(&d.0), &out_d.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (3, 0), "{got:?}");
    assert_eq!(out_d.read("before.txt"), b"stored before the revocation");
    assert_eq!(out_d.read("after.txt"), b"stored after the revocation");
    // The others see it on the roster at their next run, and it can admit and revoke like them.
    assert_eq!(node.run(|s| list(s, &cfg(&b.0))).unwrap().len(), 4);

    // The written recovery key may have been seen. A member names a new one: a new epoch begins, the old key
    // is on the roster no longer and reads nothing stored from now on, and the new one brings a device in.
    let (newer, epoch) = node.run(|s| new_recovery(s, &cfg(&b.0), &mut entropy())).unwrap();
    assert_eq!(epoch, 3);
    assert_ne!(newer, recovery);
    let members = node.run(|s| list(s, &cfg(&a.0))).unwrap();
    assert_eq!((members.len(), members.iter().filter(|m| m.recovery).count()), (4, 1));
    folder.write("last.txt", b"stored under the third key");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    let (e, f) = (Dir::new("k-e"), Dir::new("k-f"));
    request(&e.0, &mut entropy()).unwrap();
    assert!(node.run(|s| recover(s, &cfg(&e.0), &recovery, &mut entropy())).unwrap_err().contains("does not name this recovery key"));
    request(&f.0, &mut entropy()).unwrap();
    assert_eq!(node.run(|s| recover(s, &cfg(&f.0), &newer, &mut entropy())), Ok((4, 3)));
    let out_f = Dir::new("k-out-f");
    let got = node.run(|s| pull(s, &cfg(&f.0), &out_f.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (4, 0), "{got:?}");
    assert_eq!(out_f.read("last.txt"), b"stored under the third key");
}

fn lines(state: &Dir) -> usize {
    std::fs::read_to_string(state.0.join("key")).unwrap().lines().count()
}

fn device_of(state: &Dir) -> Keys {
    let text = std::fs::read_to_string(state.0.join("device")).unwrap();
    let secret: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect();
    Keys::device(&secret.try_into().unwrap())
}

/// The roster a state last read, from the copy it keeps.
fn roster_in(state: &Dir) -> Roster {
    let mut r = Roster::new(NODE, 1);
    for e in std::fs::read(state.0.join("chain")).unwrap().chunks(ENTRY) {
        r.take(e).unwrap();
    }
    r
}

/// The node stores what any device with a session writes, a revoked device among them. What such a device
/// does to the records the keys travel in costs the others a `repair`, and gives it nothing.
#[test]
fn a_device_with_a_session_that_writes_over_the_records_gains_nothing_and_a_member_repairs() {
    let node = Served::start();
    let (a, b, c, d) = (Dir::new("w-a"), Dir::new("w-b"), Dir::new("w-c"), Dir::new("w-d"));
    let folder = Dir::new("w-folder");
    init(&a.0, &mut entropy()).unwrap();
    folder.write("one.txt", b"under the first key");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    let mut prints = vec![];
    for state in [&b, &c] {
        let (keys, fingerprint) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
        node.run(|s| join(s, &cfg(&state.0))).unwrap();
        prints.push(fingerprint);
    }

    // A member that is still one hands out an epoch far ahead, with a key it chose, to leave no number for
    // the revocation that is coming. Nobody takes it.
    let roster = roster_in(&c);
    let mut planted = vec![];
    for (to, _) in roster.members() {
        planted.extend_from_slice(&envelope::seal(&roster, &device_of(&c), &to, u32::MAX, &Key::new([66; 32]), &[5; 32]).unwrap());
    }
    node.run(|s| overwrite(s, &cfg(&c.0), KEYRING, &planted)).unwrap();
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(lines(&a), 1);
    assert_eq!(node.run(|s| revoke(s, &cfg(&a.0), &prints[1], &mut entropy())), Ok((2, 2)));
    folder.write("two.txt", b"under the second key");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();

    // Revoked, it still has its session. It writes over the envelopes before the second device took its own.
    node.run(|s| overwrite(s, &cfg(&c.0), KEYRING, &[7; 100])).unwrap();
    let out_b = Dir::new("w-out-b");
    let got = node.run(|s| pull(s, &cfg(&b.0), &out_b.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len(), lines(&b)), (1, 1, 1), "{got:?}");
    // A device admitted now is found among what was written there: what is no envelope is dropped first.
    let (keys, fingerprint) = request(&d.0, &mut entropy()).unwrap();
    node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
    assert_eq!(node.run(|s| join(s, &cfg(&d.0))), Ok(3));
    assert_eq!(lines(&d), 2);
    // A member repairs: the second device is given the key again.
    assert_eq!(node.run(|s| repair(s, &cfg(&a.0), &mut entropy())), Ok((false, 4)));
    let got = node.run(|s| pull(s, &cfg(&b.0), &out_b.0)).unwrap();
    assert_eq!((got.refused.len(), lines(&b)), (0, 2), "{got:?}");
    assert_eq!(out_b.read("two.txt"), b"under the second key");

    // It writes over the links. The next epoch makes every link again, and a device that comes in by the
    // recovery key reads all three epochs.
    node.run(|s| overwrite(s, &cfg(&c.0), LINKS, &[9; 61])).unwrap();
    let (recovery, epoch) = node.run(|s| new_recovery(s, &cfg(&a.0), &mut entropy())).unwrap();
    assert_eq!(epoch, 3);
    folder.write("three.txt", b"under the third key");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    let e = Dir::new("w-e");
    request(&e.0, &mut entropy()).unwrap();
    assert_eq!(node.run(|s| recover(s, &cfg(&e.0), &recovery, &mut entropy())), Ok((4, 3)));
    let out_e = Dir::new("w-out-e");
    let got = node.run(|s| pull(s, &cfg(&e.0), &out_e.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (3, 0), "{got:?}");

    // It writes a roster of its own over the roster: itself first, as if the household began with it.
    let stranger = Keys::device(&[44; 32]);
    let forged = Entry::sign(&Roster::new(NODE, 1), Kind::Add, &stranger.public(), &stranger);
    node.run(|s| overwrite(s, &cfg(&c.0), ROSTER, &forged)).unwrap();
    for state in [&a, &b, &d] {
        let before = std::fs::read(state.0.join("key")).unwrap();
        assert!(node.run(|s| pull(s, &cfg(&state.0), &out_b.0)).unwrap_err().contains("cut short or replaced"));
        assert!(node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap_err().contains("cut short or replaced"));
        assert_eq!(std::fs::read(state.0.join("key")).unwrap(), before);
    }
    let (keys, fingerprint) = request(&Dir::new("w-f").0, &mut entropy()).unwrap();
    assert!(node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap_err().contains("cut short or replaced"));
    // The revoked device kept the roster from before it was revoked, on which it is a member, and puts that
    // one there. The others saw the roster longer than that and refuse it like the forged one.
    assert_eq!(node.run(|s| repair(s, &cfg(&c.0), &mut entropy())), Ok((true, 4)));
    for state in [&a, &b, &d] {
        assert!(node.run(|s| pull(s, &cfg(&state.0), &out_b.0)).unwrap_err().contains("cut short or replaced"));
    }
    // So is the copy of a member that has not run since the last change (the second device has not seen the
    // new recovery key or the device it brought in): the ones that saw more refuse it.
    assert_eq!(node.run(|s| repair(s, &cfg(&b.0), &mut entropy())), Ok((true, 4)));
    assert!(node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap_err().contains("cut short or replaced"));
    // The member that saw the roster at its longest (the one the recovery key brought in last) puts it back
    // from its own copy, and everyone carries on.
    assert_eq!(node.run(|s| repair(s, &cfg(&e.0), &mut entropy())), Ok((true, 5)));
    folder.write("four.txt", b"after the repair");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    let got = node.run(|s| pull(s, &cfg(&d.0), &Dir::new("w-out-d").0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (4, 0), "{got:?}");
    assert_eq!(node.run(|s| list(s, &cfg(&e.0))).unwrap().len(), 5);
}

/// A device keeps the checkpoints it has read. A node that showed it once that it is behind what another
/// member stored cannot take that back by serving older checkpoints, or none.
#[test]
fn a_checkpoint_once_read_is_not_forgotten_when_the_node_serves_older_ones() {
    let node = Served::start();
    let (a, b, c) = (Dir::new("m-a"), Dir::new("m-b"), Dir::new("m-c"));
    let folder = Dir::new("m-folder");
    init(&a.0, &mut entropy()).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    for state in [&b, &c] {
        let (keys, fingerprint) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
        node.run(|s| join(s, &cfg(&state.0))).unwrap();
    }
    folder.write("one.txt", b"stored by the first device");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    let seen = node.run(|s| check(s, &cfg(&b.0), false)).unwrap();
    assert_eq!((seen.behind, seen.withheld, seen.open()), (None, 0, 0));
    let first = std::fs::read(b.0.join("marks")).unwrap();
    assert_eq!(first.len(), CHECKPOINT);

    // The first device signs that it saw a root far ahead of what the node answers: the node is on an older
    // state of its disk. The second device is told.
    let ahead = seen.newest + 1_000_000;
    let signed = checkpoint::sign(&roster_in(&b), &device_of(&a), 1, ahead);
    node.run(|s| overwrite(s, &cfg(&a.0), CHECKPOINTS, &signed)).unwrap();
    let told = node.run(|s| check(s, &cfg(&b.0), false)).unwrap();
    assert_eq!((told.behind.map(|b| b.0), told.withheld, told.open()), (Some(ahead), 0, 1));

    // The checkpoints are written over: with nothing, then with the first device's older one. The second
    // device is still told, and told that what it read is served no longer.
    for served in [&[3u8; 40][..], &first[..]] {
        node.run(|s| overwrite(s, &cfg(&c.0), CHECKPOINTS, served)).unwrap();
        let told = node.run(|s| check(s, &cfg(&b.0), false)).unwrap();
        assert_eq!((told.behind.map(|b| b.0), told.withheld, told.open()), (Some(ahead), 1, 2));
    }
    // The third device read no checkpoint before, and is told nothing.
    assert_eq!(node.run(|s| check(s, &cfg(&c.0), false)).unwrap().behind, None);

    // Until the second device hands it what it holds, by a way the node has no part in. Nothing the node
    // serves changed, the third device is told all the same, and it is not told that the node withholds
    // anything: the node never served it that checkpoint.
    let carried = hsp_sync::members::carry(&cfg(&b.0)).unwrap();
    assert_eq!(carried.members, 2, "the first device's far-ahead one and its own, signed now");
    let took = hsp_sync::members::take_carried(&cfg(&c.0), &carried.text).unwrap();
    assert_eq!((took.taken, took.known, took.refused, took.signed), (2, 0, 0, ahead));
    assert!(took.seen < ahead);
    let told = node.run(|s| check(s, &cfg(&c.0), false)).unwrap();
    assert_eq!((told.behind.map(|b| b.0), told.withheld, told.open()), (Some(ahead), 0, 1));
    // Taken twice it tells nothing new; a line changed in one digit, a line of another kind, and a
    // checkpoint signed by a key that is no member are refused and change nothing.
    let again = hsp_sync::members::take_carried(&cfg(&c.0), &carried.text).unwrap();
    assert_eq!((again.taken, again.known, again.refused), (0, 2, 0));
    let stranger = Dir::new("m-stranger");
    request(&stranger.0, &mut entropy()).unwrap();
    let forged = checkpoint::sign(&roster_in(&b), &device_of(&stranger), 1, ahead + 5);
    let hex: String = forged.iter().map(|x| format!("{x:02x}")).collect();
    let line = carried.text.lines().next().unwrap();
    let flipped = format!("{}{}", &line[..line.len() - 1], if line.ends_with('0') { '1' } else { '0' });
    let kept = std::fs::read(c.0.join("carried")).unwrap();
    for bad in [format!("HPSC1-{hex}"), flipped, "hello".to_string(), "HPSC1-00".to_string()] {
        assert!(hsp_sync::members::take_carried(&cfg(&c.0), &bad).is_err(), "{bad}");
    }
    assert_eq!(std::fs::read(c.0.join("carried")).unwrap(), kept);
    // A device that was never enrolled has no roster to check them against.
    assert!(hsp_sync::members::take_carried(&cfg(&stranger.0), &carried.text).is_err());
    assert!(hsp_sync::members::carry(&cfg(&stranger.0)).is_err());
    std::fs::remove_file(c.0.join("carried")).unwrap();
    assert_eq!(node.run(|s| check(s, &cfg(&c.0), false)).unwrap().behind, None);

    // The second device repairs: its copy goes back to the node, and the third is told as well.
    node.run(|s| repair(s, &cfg(&b.0), &mut entropy())).unwrap();
    let told = node.run(|s| check(s, &cfg(&b.0), false)).unwrap();
    assert_eq!((told.behind.map(|b| b.0), told.withheld), (Some(ahead), 0));
    assert_eq!(node.run(|s| check(s, &cfg(&c.0), false)).unwrap().behind.map(|b| b.0), Some(ahead));

    // A run that stores puts the others' checkpoints back too: written over once more, the third device
    // stores a file, and the first device's checkpoint is there again beside its own.
    node.run(|s| overwrite(s, &cfg(&a.0), CHECKPOINTS, &[])).unwrap();
    folder.write("two.txt", b"stored by the third device");
    node.run(|s| push(s, &cfg(&c.0), &folder.0, &mut entropy())).unwrap();
    let members = node.run(|s| list(s, &cfg(&a.0))).unwrap();
    assert_eq!(members.iter().filter_map(|m| m.saw).max(), Some(ahead));
    assert_eq!(members.iter().filter(|m| m.saw.is_some()).count(), 2);
}

/// A member can hand out a second, different key for an epoch. A device that is handed both stores nothing
/// under either; a revocation begins an epoch that links back to one of them, and every device keeps that one.
#[test]
fn two_keys_for_one_epoch_stop_the_storing_and_the_next_epoch_settles_which_is_kept() {
    let node = Served::start();
    let (a, b, c, d) = (Dir::new("t-a"), Dir::new("t-b"), Dir::new("t-c"), Dir::new("t-d"));
    let folder = Dir::new("t-folder");
    init(&a.0, &mut entropy()).unwrap();
    folder.write("one.txt", b"under the household's key");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    let mut prints = vec![];
    for state in [&b, &c] {
        let (keys, fingerprint) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
        node.run(|s| join(s, &cfg(&state.0))).unwrap();
        prints.push(fingerprint);
    }

    // The fourth device is admitted. Before it joins, the third, a member, puts envelopes of a key it chose
    // in place of the real ones. The fourth takes that key: it has nothing to compare it with.
    let (keys, fingerprint) = request(&d.0, &mut entropy()).unwrap();
    node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
    let roster = roster_in(&a);
    let planted: Vec<u8> = roster.members().flat_map(|(to, _)| envelope::seal(&roster, &device_of(&c), &to, 1, &Key::new([66; 32]), &[5; 32]).unwrap()).collect();
    node.run(|s| overwrite(s, &cfg(&c.0), KEYRING, &planted)).unwrap();
    node.run(|s| join(s, &cfg(&d.0))).unwrap();
    let out_d = Dir::new("t-out-d");
    let got = node.run(|s| pull(s, &cfg(&d.0), &out_d.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (0, 1), "{got:?}");

    // The second device held the real key and is now handed the other: it stores nothing, and says whose
    // envelope differs. Reading goes on.
    let theirs = Dir::new("t-theirs");
    theirs.write("reply.txt", b"from the second device");
    let refused = node.run(|s| push(s, &cfg(&b.0), &theirs.0, &mut entropy())).unwrap_err();
    assert!(refused.contains("two different keys") && refused.contains(&prints[1]), "{refused}");
    let out_b = Dir::new("t-out-b");
    assert_eq!(node.run(|s| pull(s, &cfg(&b.0), &out_b.0)).unwrap().files.len(), 1);
    // A member repairs, so the real key is handed out again. The fourth device now holds one and is handed
    // the other, and stores nothing either; the envelope that differs from its own is the first device's.
    node.run(|s| repair(s, &cfg(&a.0), &mut entropy())).unwrap();
    let first = node.run(|s| list(s, &cfg(&a.0))).unwrap().into_iter().find(|m| m.this_device).unwrap().fingerprint;
    let refused = node.run(|s| push(s, &cfg(&d.0), &theirs.0, &mut entropy())).unwrap_err();
    assert!(refused.contains("two different keys") && refused.contains(&first), "{refused}");

    // The first device revokes the third. The epoch that begins links back to the first device's key.
    assert_eq!(node.run(|s| revoke(s, &cfg(&a.0), &prints[1], &mut entropy())), Ok((3, 2)));
    // The second device stores again. The fourth drops the key it was given first, keeps the household's,
    // and reads what was stored before and after.
    node.run(|s| push(s, &cfg(&b.0), &theirs.0, &mut entropy())).unwrap();
    let got = node.run(|s| pull(s, &cfg(&d.0), &out_d.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (2, 0), "{got:?}");
    assert_eq!(out_d.read("one.txt"), b"under the household's key");
    assert_eq!(out_d.read("reply.txt"), b"from the second device");
    node.run(|s| push(s, &cfg(&d.0), &theirs.0, &mut entropy())).unwrap();
    assert!(!d.0.join("doubt").exists() && !b.0.join("doubt").exists());
}

/// A part of a file is read without the rest: only the chunks the bytes are in come down, on a device that
/// stored the file and on one that never fetched it.
#[test]
fn a_part_of_a_file_is_read_without_fetching_the_rest() {
    let node = Served::start();
    let (a, b) = (Dir::new("r-a"), Dir::new("r-b"));
    let folder = Dir::new("r-folder");
    init(&a.0, &mut entropy()).unwrap();
    // Small chunks, so that the file has many: 16 blocks sealed, 65,516 bytes each in the clear.
    let small = |state| Config { chunk_blocks: 16, ..cfg(state) };
    let each = 16 * 4096 - 20;
    let file = big();
    let chunks = file.len().div_ceil(each) as u16;
    assert_eq!(chunks, 11);
    folder.write("big.bin", &file);
    folder.write("small.txt", b"a short file");
    node.run(|s| push(s, &small(&a.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    let (keys, fingerprint) = request(&b.0, &mut entropy()).unwrap();
    node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
    node.run(|s| join(s, &cfg(&b.0))).unwrap();

    // Inside one chunk, across two, the first bytes, the last, past the end, and the whole file. The second
    // device has fetched nothing and finds the file by its name in the records.
    for state in [&a, &b] {
        // The first read of a version fetches its first chunk for the chunk length; the ones after do not.
        for (from, len, fetched) in [(300_000usize, 1000usize, 2u16), (300_000, 1000, 1), (65_000, 1000, 2), (0, 10, 1), (file.len() - 5, 100, 1), (5 * each, each, 1), (0, usize::MAX, chunks)] {
            let got = node.run(|s| read(s, &cfg(&state.0), "big.bin", from as u64, len as u64)).unwrap();
            let end = from.saturating_add(len).min(file.len());
            assert_eq!(got.bytes, &file[from..end], "{from} {len}");
            assert_eq!((got.len, got.chunks, got.fetched), (file.len() as u64, chunks, fetched), "{from} {len}");
        }
        let got = node.run(|s| read(s, &cfg(&state.0), "big.bin", file.len() as u64, 10)).unwrap();
        assert_eq!((got.bytes.len(), got.fetched), (0, 0));
        assert_eq!(node.run(|s| read(s, &cfg(&state.0), "small.txt", 2, 5)).unwrap().bytes, b"short");
        assert!(node.run(|s| read(s, &cfg(&state.0), "none.txt", 0, 5)).unwrap_err().contains("no object"));
    }
    // A kept chunk length that is not the file's: one the file's length rules out is not used, and one it
    // allows is found out by the chunks' own lengths. Either way the bytes are right.
    let line = std::fs::read_to_string(b.0.join("chunklen")).unwrap();
    for wrong in [each as u64 / 2, each as u64 + 1000] {
        std::fs::write(b.0.join("chunklen"), line.replace(&each.to_string(), &wrong.to_string())).unwrap();
        let got = node.run(|s| read(s, &cfg(&b.0), "big.bin", 300_000, 1000)).unwrap();
        assert_eq!(got.bytes, &file[300_000..301_000], "{wrong}");
    }
    // Nothing was written into the second device's tables: a part is not a fetched file.
    assert!(!b.0.join("fetched").exists());

    // The file is stored again, shorter. A read gives the new bytes, and one past its new end gives none.
    folder.write("big.bin", &file[..100_000]);
    node.run(|s| push(s, &small(&a.0), &folder.0, &mut entropy())).unwrap();
    let got = node.run(|s| read(s, &cfg(&b.0), "big.bin", 99_990, 100)).unwrap();
    assert_eq!((got.bytes.as_slice(), got.len, got.chunks), (&file[99_990..100_000], 100_000, 2));
    assert_eq!(node.run(|s| read(s, &cfg(&b.0), "big.bin", 300_000, 10)).unwrap().bytes.len(), 0);
}

#[test]
fn the_owner_restores_a_snapshot_and_the_other_devices_take_it_only_on_the_owners_word() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(now));
    let (a, b, c, folder) = (Dir::new("s-a"), Dir::new("s-b"), Dir::new("s-c"), Dir::new("s-folder"));
    init(&a.0, &mut entropy()).unwrap();
    folder.write("plan.txt", b"the plan as it was");
    folder.write("photo", &big());
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    let mut prints = vec![];
    for state in [&b, &c] {
        let (keys, fingerprint) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
        node.run(|s| join(s, &cfg(&state.0))).unwrap();
        prints.push(fingerprint);
    }

    // The snapshot, locked for a day. What the shell and the node refuse.
    assert!(node.run(|s| snapshot(s, &cfg(&a.0), 32, 0)).is_err());
    assert!(node.run(|s| snapshot(s, &cfg(&a.0), 0, 31)).is_err());
    let held = node.run(|s| snapshot(s, &cfg(&a.0), 0, 1)).unwrap();
    assert!(node.run(|s| snapshot(s, &cfg(&a.0), 0, 0)).unwrap_err().contains("taken"));
    let all = node.run(|s| snapshots(s, &cfg(&a.0))).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!((all[0].number, all[0].generation), (0, held));
    assert!((now + 86_400..now + 86_400 + 60).contains(&all[0].lock_until));
    assert!(node.run(|s| drop_snapshot(s, &cfg(&a.0), 0)).unwrap_err().contains("locked until"));
    // An unlocked one is deleted by the device that took it.
    node.run(|s| snapshot(s, &cfg(&a.0), 1, 0)).unwrap();
    node.run(|s| drop_snapshot(s, &cfg(&a.0), 1)).unwrap();
    assert_eq!(node.run(|s| snapshots(s, &cfg(&a.0))).unwrap().len(), 1);

    // After it: the third device is revoked, a file is written over, one is removed and one is new.
    assert_eq!(node.run(|s| revoke(s, &cfg(&a.0), &prints[1], &mut entropy())), Ok((2, 2)));
    folder.write("plan.txt", b"written over: pay to read it");
    folder.write("later.txt", b"stored after the snapshot");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| remove(s, &cfg(&a.0), "photo")).unwrap();
    // The second device has read all of that.
    let out_b = Dir::new("s-out-b");
    node.run(|s| pull(s, &cfg(&b.0), &out_b.0)).unwrap();
    assert_eq!(out_b.read("plan.txt"), b"written over: pay to read it");

    // The owner restores. The plan is its older version, the later file is gone, the photo is back.
    let done = node.run(|s| restore(s, &cfg(&a.0), 0, &mut entropy())).unwrap();
    assert_eq!((done.older, done.gone, done.repaired), (1, 1, true), "{done:?}");
    let c1 = node.run(|s| check(s, &cfg(&a.0), false)).unwrap();
    assert_eq!((c1.open(), c1.behind, c1.newest >= done.root), (0, None, true), "{c1:?}");
    let out_a = Dir::new("s-out-a");
    let got = node.run(|s| pull(s, &cfg(&a.0), &out_a.0)).unwrap();
    assert_eq!(got.refused.len(), 0, "{got:?}");
    assert_eq!(out_a.read("plan.txt"), b"the plan as it was");
    assert_eq!(out_a.read("photo"), big());
    assert!(!out_a.0.join("later.txt").exists());

    // The roster went back with everything else, and the owner's device put it back: the revoked device is
    // still not a member, and its run stops.
    let members = node.run(|s| list(s, &cfg(&a.0))).unwrap();
    assert_eq!(members.len(), 3, "{members:?}");
    let out_c = Dir::new("s-out-c");
    assert!(node.run(|s| pull(s, &cfg(&c.0), &out_c.0)).unwrap_err().contains("revoked"));

    // The second device holds the newer generations: to it the node is serving old data, and it says so. It
    // fetches nothing of those objects until its owner says a snapshot was restored.
    let seen = node.run(|s| check(s, &cfg(&b.0), false)).unwrap();
    assert!(seen.open() >= 2, "{seen:?}");
    assert!(seen.findings.iter().any(|f| matches!(f, Finding::Stale { object: 1 | 2, .. })));
    // Its check of the store passes nothing that is older than it has seen.
    let v = node.run(|s| verify(s, &cfg(&b.0), None, None)).unwrap();
    assert!(v.refused.iter().any(|r| r.1.contains("an older version")) && !v.whole.iter().any(|f| f.0 == "plan.txt"), "{v:?}");
    let out_b2 = Dir::new("s-out-b2");
    let got = node.run(|s| pull(s, &cfg(&b.0), &out_b2.0));
    assert!(got.as_ref().map_or(true, |g| !g.files.iter().any(|f| f.0 == "plan.txt")), "{got:?}");
    assert!(!out_b2.0.join("plan.txt").exists());
    let after = node.run(|s| check_with(s, &cfg(&b.0), false, true)).unwrap();
    assert_eq!(after.open(), 0, "{after:?}");
    let got = node.run(|s| pull(s, &cfg(&b.0), &out_b2.0)).unwrap();
    assert_eq!(got.refused.len(), 0, "{got:?}");
    assert_eq!(out_b2.read("plan.txt"), b"the plan as it was");
    assert_eq!(out_b2.read("photo"), big());

    // The owner stores again after the restore, and the second device reads it.
    folder.write("plan.txt", b"the plan, changed after the restore");
    std::fs::remove_file(folder.0.join("later.txt")).unwrap();
    let p = node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.skipped.is_empty() && p.stored.iter().any(|f| f.0 == "plan.txt"), "{p:?}");
    node.run(|s| pull(s, &cfg(&b.0), &out_b2.0)).unwrap();
    assert_eq!(out_b2.read("plan.txt"), b"the plan, changed after the restore");

    // A device the node gives no such right takes no snapshot and restores nothing.
    let plain = Served::start();
    let d = Dir::new("s-d");
    init(&d.0, &mut entropy()).unwrap();
    assert!(plain.run(|s| snapshot(s, &cfg(&d.0), 0, 0)).unwrap_err().contains("does not let this device"));
    assert!(plain.run(|s| restore(s, &cfg(&d.0), 0, &mut entropy())).unwrap_err().contains("does not let this device"));
    assert_eq!(Restored::default().root, 0);
}

#[test]
fn everything_stored_is_read_back_and_checked_whole_and_nothing_is_written() {
    let node = Served::start();
    let (state, folder) = (Dir::new("v-state"), Dir::new("v-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("notes.txt", b"the first text");
    folder.write("empty", b"");
    folder.write("films/big.bin", &big());
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    let before: Vec<_> = std::fs::read_dir(&state.0).unwrap().map(|e| e.unwrap().file_name()).collect();

    // The device that stored them: all whole, and the bytes it stored.
    let v = node.run(|s| verify(s, &cfg(&state.0), None, None)).unwrap();
    assert_eq!(v.whole, [("empty".into(), 1, 1, 0), ("films/big.bin".into(), 2, 1, 700_000), ("notes.txt".into(), 3, 1, 14)]);
    assert_eq!((v.matched, v.differs.len(), v.refused.len(), v.bytes, v.checked.open()), (3, 0, 0, 700_014, 0), "{v:?}");
    let after: Vec<_> = std::fs::read_dir(&state.0).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(before.len(), after.len(), "no new file in the state");

    // One file by name: the others are not fetched.
    let v = node.run(|s| verify(s, &cfg(&state.0), Some("films/big.bin"), None)).unwrap();
    assert_eq!((v.whole.len(), v.matched, v.bytes), (1, 1, 700_000), "{v:?}");
    assert!(node.run(|s| verify(s, &cfg(&state.0), Some("no such file"), None)).unwrap_err().contains("no object"));

    // A sample of two of the three, and one larger than the store.
    let v = node.run(|s| verify(s, &cfg(&state.0), None, Some((2, &mut entropy())))).unwrap();
    assert_eq!((v.whole.len(), v.matched, v.of), (2, 2, 3), "{v:?}");
    let v = node.run(|s| verify(s, &cfg(&state.0), None, Some((9, &mut entropy())))).unwrap();
    assert_eq!((v.whole.len(), v.of), (3, 3), "{v:?}");

    // A device with the key and nothing else: whole, and it has no bytes of its own to compare with.
    let other = Dir::new("v-other");
    std::fs::copy(state.0.join("key"), other.0.join("key")).unwrap();
    let v = node.run(|s| verify(s, &cfg(&other.0), None, None)).unwrap();
    assert_eq!((v.whole.len(), v.matched, v.refused.len()), (3, 0, 0), "{v:?}");
    assert!(!other.0.join("fetched").exists() && !other.0.join("fetching").exists());

    // The file on the node is not the one this state says it stored at that generation: named.
    let table = std::fs::read_to_string(state.0.join("table")).unwrap();
    let changed: String = table.lines().map(|l| {
        let f: Vec<&str> = l.splitn(4, '\t').collect();
        if f[3] == "notes.txt" { format!("{}\t{}\t{}\t{}\n", f[0], f[1], "ab".repeat(32), f[3]) } else { format!("{l}\n") }
    }).collect();
    std::fs::write(state.0.join("table"), changed).unwrap();
    let v = node.run(|s| verify(s, &cfg(&state.0), None, None)).unwrap();
    assert_eq!((v.whole.len(), v.matched, v.differs.clone()), (3, 2, vec!["notes.txt".to_string()]), "{v:?}");

    // Another key: nothing passes.
    let stranger = Dir::new("v-stranger");
    init(&stranger.0, &mut entropy()).unwrap();
    let v = node.run(|s| verify(s, &cfg(&stranger.0), None, None)).unwrap();
    assert_eq!((v.whole.len(), v.refused.len()), (0, 3), "{v:?}");
}

#[test]
fn a_folder_rewritten_as_a_whole_is_not_stored_until_the_owner_says_so() {
    let node = Served::start();
    let (state, folder, out) = (Dir::new("held-state"), Dir::new("held-folder"), Dir::new("held-out"));
    init(&state.0, &mut entropy()).unwrap();
    for i in 0..6 {
        folder.write(&format!("doc{i}.txt"), format!("the text of document {i}").as_bytes());
    }
    let bound = |state| Config { mass: 4, ..cfg(state) };
    // A first run has nothing to replace, however many files it stores.
    let p = node.run(|s| push(s, &bound(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.held_back), (6, 0));
    // Three changed and two new: under the bound, stored.
    for i in 0..3 {
        folder.write(&format!("doc{i}.txt"), format!("document {i}, edited").as_bytes());
    }
    folder.write("new-a", b"a");
    folder.write("new-b", b"b");
    let p = node.run(|s| push(s, &bound(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.held_back), (5, 0));

    // Every document rewritten, and a note left beside them: nothing goes up, the note included.
    for i in 0..6 {
        folder.write(&format!("doc{i}.txt"), &[0xA5 ^ i as u8; 40]);
    }
    folder.write("READ-ME-TO-GET-YOUR-FILES-BACK", b"pay");
    let p = node.run(|s| push(s, &bound(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.held_back, p.same), (0, 6, 0), "{p:?}");
    // The node holds the documents as they were: fetched into another folder with the key alone.
    let other = Dir::new("held-other");
    std::fs::copy(state.0.join("key"), other.0.join("key")).unwrap();
    let got = node.run(|s| pull(s, &cfg(&other.0), &out.0)).unwrap();
    assert_eq!(got.files.len(), 8, "{got:?}");
    assert_eq!(out.read("doc0.txt"), b"document 0, edited");
    assert_eq!(out.read("doc5.txt"), b"the text of document 5");
    assert!(!out.0.join("READ-ME-TO-GET-YOUR-FILES-BACK").exists());
    // Held back again on the next run: it is not a thing a second try gets past.
    assert_eq!(node.run(|s| push(s, &bound(&state.0), &folder.0, &mut entropy())).unwrap().held_back, 6);

    // The owner's word (no bound): stored.
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), p.held_back), (7, 0), "{p:?}");
}

#[test]
fn the_owner_sets_a_limit_and_a_push_past_it_is_skipped_until_the_limit_is_raised() {
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(1_800_000_000));
    let (state, folder) = (Dir::new("q-state"), Dir::new("q-folder"));
    init(&state.0, &mut entropy()).unwrap();

    // An empty namespace is counted, with no limit.
    let u = node.run(|s| usage(s, &cfg(&state.0))).unwrap();
    assert_eq!((u.counted, u.limit), (Some((0, 0)), 0));
    assert!(u.volume > 0);

    folder.write("one.bin", &big());
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.skipped.is_empty(), "{:?}", p.skipped);
    let (live, held) = node.run(|s| usage(s, &cfg(&state.0))).unwrap().counted.unwrap();
    // 700,000 bytes are 171 blocks; the records of the object and of the index come on top.
    assert!((171..256).contains(&live) && held == 0, "{live} {held}");

    // One megabyte: the file stored fits, a second one does not.
    node.run(|s| set_limit(s, &cfg(&state.0), 256)).unwrap();
    assert_eq!(node.run(|s| usage(s, &cfg(&state.0))).unwrap().limit, 256);
    folder.write("two.bin", &big());
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert_eq!(p.stored.len(), 0);
    // Its bytes alone are more than the room left: nothing of it was sent.
    assert!(p.skipped.iter().any(|(name, why)| name == "two.bin" && why.starts_with("not sent") && why.contains("at its limit")), "{:?}", p.skipped);
    // A file whose bytes fit and whose records do not is sent, refused by the node, and its upload given up.
    node.run(|s| set_limit(s, &cfg(&state.0), live + 172)).unwrap();
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.skipped.iter().any(|(name, why)| name == "two.bin" && why.contains("the node refused, code 21")), "{:?}", p.skipped);
    // What was stored before is still read whole.
    let out = Dir::new("q-out");
    let got = node.run(|s| pull(s, &cfg(&state.0), &out.0)).unwrap();
    assert!(got.refused.is_empty());
    assert_eq!(out.read("one.bin"), big());

    // The owner raises it, and the same push goes through.
    // The limit is the room for this one file and no more: the upload the node refused holds nothing of it.
    node.run(|s| set_limit(s, &cfg(&state.0), 2 * live + 8)).unwrap();
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.skipped.is_empty() && p.stored.iter().any(|(name, ..)| name == "two.bin"), "{:?} {:?}", p.stored, p.skipped);
    let u = node.run(|s| usage(s, &cfg(&state.0))).unwrap();
    assert!(u.counted.unwrap().0 > live && u.counted.unwrap().0 <= 2 * live + 8);
    // No limit again.
    node.run(|s| set_limit(s, &cfg(&state.0), 0)).unwrap();
    assert_eq!(node.run(|s| usage(s, &cfg(&state.0))).unwrap().limit, 0);

    // A device that is not the owner reads the numbers and sets nothing.
    let plain = Served::start();
    let d = Dir::new("q-d");
    init(&d.0, &mut entropy()).unwrap();
    assert!(plain.run(|s| usage(s, &cfg(&d.0))).is_ok());
    assert!(plain.run(|s| set_limit(s, &cfg(&d.0), 256)).unwrap_err().contains("does not let this device"));
    assert_eq!(plain.run(|s| usage(s, &cfg(&d.0))).unwrap().limit, 0);
}

#[test]
fn what_a_snapshot_holds_of_a_removed_file_counts_until_the_snapshot_is_gone() {
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(1_800_000_000));
    let (state, folder) = (Dir::new("qs-state"), Dir::new("qs-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("one.bin", &big());
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    let (live, _) = node.run(|s| usage(s, &cfg(&state.0))).unwrap().counted.unwrap();
    node.run(|s| snapshot(s, &cfg(&state.0), 0, 0)).unwrap();

    // Removed: its blocks leave the files' number and stay counted, because the snapshot holds them.
    node.run(|s| remove(s, &cfg(&state.0), "one.bin")).unwrap();
    let (after, held) = node.run(|s| usage(s, &cfg(&state.0))).unwrap().counted.unwrap();
    assert!(after < live && held >= 171 && after + held >= live, "{live} -> {after} + {held}");

    // So under a limit the removal made no room for a file of the same size.
    node.run(|s| set_limit(s, &cfg(&state.0), live + 8)).unwrap();
    std::fs::remove_file(folder.0.join("one.bin")).unwrap();
    folder.write("two.bin", &big());
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    // Sent and refused by the node, which knows what the snapshot holds; the shell does not hold a file back
    // for that number, because it can be too high.
    assert!(p.skipped.iter().any(|(name, why)| name == "two.bin" && why.contains("the node refused, code 21")), "{:?}", p.skipped);

    // With the snapshot gone the node counts again when the room is next needed, but no sooner than a minute
    // after it last counted (which was for the push it refused): until then the push is refused as before.
    node.run(|s| drop_snapshot(s, &cfg(&state.0), 0)).unwrap();
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.skipped.iter().any(|(name, why)| name == "two.bin" && why.contains("the node refused, code 21")), "{:?}", p.skipped);
    // A minute on, the file goes in.
    node.later(hsp_core::RECOUNT_FLOOR);
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.skipped.is_empty() && p.stored.len() == 1, "{:?} {:?}", p.stored, p.skipped);
    let (now, held) = node.run(|s| usage(s, &cfg(&state.0))).unwrap().counted.unwrap();
    assert!(held == 0 && now <= live + 8, "{now} {held}");
}

#[test]
fn the_owner_sets_the_snapshot_schedule_and_another_look_finds_the_change_once() {
    const H: u64 = 3600;
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(1_800_000_000));
    let state = Dir::new("sch-state");
    init(&state.0, &mut entropy()).unwrap();
    // A node whose service set no schedule and whose owner set none says none.
    assert_eq!(node.run(|s| schedule(s, &cfg(&state.0))).unwrap(), None);
    assert!(node.run(|s| check(s, &cfg(&state.0), false)).unwrap().schedule_changed.is_none());

    // Below the floor: a lock shorter than the period and seven days. Nothing is set.
    let low = node.run(|s| set_schedule(s, &cfg(&state.0), 24 * H, 14, 7 * 24 * H)).unwrap_err();
    assert!(low.contains("a snapshot schedule the node does not take") && low.contains("code 22"), "{low}");
    // Outside the ranges: too often, too few kept, locked longer than kept.
    for (every, keep, lock) in [(5 * H, 30, 8 * 24 * H), (24 * H, 1, 8 * 24 * H), (24 * H, 8, 9 * 24 * H), (24 * H, 31, 31 * 24 * H), (0, 0, 0)] {
        assert!(node.run(|s| set_schedule(s, &cfg(&state.0), every, keep, lock)).is_err(), "{every} {keep} {lock}");
    }
    assert_eq!(node.run(|s| schedule(s, &cfg(&state.0))).unwrap(), None);

    // Every twelve hours, 20 kept, each locked for eight days.
    node.run(|s| set_schedule(s, &cfg(&state.0), 12 * H, 20, 8 * 24 * H)).unwrap();
    let got = node.run(|s| schedule(s, &cfg(&state.0))).unwrap().unwrap();
    assert_eq!((got.every, got.keep, got.lock, got.set, got.skipped), (12 * H, 20, 8 * 24 * H, Some((1_800_000_000, 1)), false));
    // The device that set it has seen it: its own change is not news.
    assert!(node.run(|s| check(s, &cfg(&state.0), false)).unwrap().schedule_changed.is_none());

    // A second device of the same owner has not: its check says so once, and with what it is now.
    let other = Dir::new("sch-other");
    init(&other.0, &mut entropy()).unwrap();
    let c = node.run(|s| check(s, &cfg(&other.0), false)).unwrap();
    assert_eq!(c.schedule_changed, Some((got, None)));
    assert!(node.run(|s| check(s, &cfg(&other.0), false)).unwrap().schedule_changed.is_none());
    // Set again from the first: the second finds the change, with what it saw before.
    node.run(|s| set_schedule(s, &cfg(&state.0), 24 * H, 30, 30 * 24 * H)).unwrap();
    let (now, before) = node.run(|s| check(s, &cfg(&other.0), false)).unwrap().schedule_changed.unwrap();
    assert_eq!((now.every, now.keep, now.lock, now.set), (24 * H, 30, 30 * 24 * H, Some((1_800_000_000, 2))));
    assert_eq!(before.map(|b| (b.every, b.set)), Some((12 * H, Some((1_800_000_000, 1)))));

    // A device that is not the owner reads it and sets nothing; a node with no clock sets none either.
    let plain = Served::start_with(Volume { snapshot: true, owner: false }, Some(1_800_000_000));
    let d = Dir::new("sch-d");
    init(&d.0, &mut entropy()).unwrap();
    assert!(plain.run(|s| set_schedule(s, &cfg(&d.0), 12 * H, 20, 8 * 24 * H)).unwrap_err().contains("does not let this device"));
    assert_eq!(plain.run(|s| schedule(s, &cfg(&d.0))).unwrap(), None);
    let blind = Served::start_with(Volume { snapshot: true, owner: true }, None);
    assert!(blind.run(|s| set_schedule(s, &cfg(&d.0), 12 * H, 20, 8 * 24 * H)).is_err());
}

#[test]
fn a_node_that_does_not_take_its_snapshots_is_found_by_check() {
    const H: u64 = 3600;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let node = Served::start_with(Volume { snapshot: true, owner: true }, Some(now));
    let state = Dir::new("kept-state");
    init(&state.0, &mut entropy()).unwrap();
    // No schedule: nothing to hold the node to.
    assert_eq!(node.run(|s| schedule_kept(s, &cfg(&state.0))).unwrap(), None);
    assert!(node.run(|s| check(s, &cfg(&state.0), false)).unwrap().schedule_broken.is_none());

    // A schedule, and a node whose timer has not run: it says every twelve hours and lists none.
    node.run(|s| set_schedule(s, &cfg(&state.0), 12 * H, 20, 8 * 24 * H)).unwrap();
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    let (_, k) = c.schedule_broken.unwrap();
    assert_eq!(k, Kept { listed: 0, newest_age: None, late: true, lock_short: 0, stale: None });
    assert_eq!(c.open(), 1, "the owner is told");

    // Its timer runs: one snapshot, locked as the schedule says, and the check is quiet.
    node.at(now);
    let (sched, k) = node.run(|s| schedule_kept(s, &cfg(&state.0))).unwrap().unwrap();
    assert_eq!((k.listed, k.late, k.lock_short), (1, false, 0), "{k:?}");
    assert!(k.newest_age.unwrap() < 60);
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    assert!(c.schedule_broken.is_none() && c.open() == 0, "{c:?}");
    let shots = node.run(|s| snapshots(s, &cfg(&state.0))).unwrap();
    assert_eq!(shots.len(), 1);
    assert_eq!(shots[0].taken, Some(now));
    assert_eq!(shots[0].lock_until, now + 8 * 24 * H);

    // The same listing read later: a period and the slack on it is still in time, a minute more is late.
    assert!(!kept(&sched, &shots, now + late_after(12 * H)).late);
    let late = kept(&sched, &shots, now + late_after(12 * H) + 60);
    assert!(late.late && late.open());
    assert_eq!(late_after(12 * H), 14 * H);
    assert_eq!(late_after(7 * 24 * H), 7 * 24 * H + 21 * H);

    // A device's snapshot does not stand in for the node's, whatever its label says and however new it is.
    node.run(|s| snapshot(s, &cfg(&state.0), 3, 0)).unwrap();
    let with_device = node.run(|s| snapshots(s, &cfg(&state.0))).unwrap();
    assert_eq!(with_device.len(), 2);
    assert_eq!(kept(&sched, &with_device, now + 20 * H).listed, 1);
    assert!(kept(&sched, &with_device, now + 20 * H).late);

    // A node that locks for a day less than it says.
    let short = [Shot { number: 40, generation: 9, lock_until: now + 7 * 24 * H, taken: Some(now) }];
    assert_eq!(kept(&sched, &short, now + H), Kept { listed: 1, newest_age: Some(H), late: false, lock_short: 24 * H, stale: None });
    // Not held against a snapshot from before the schedule was last set: it has the lock of its day.
    let later = Sched { set: Some((now + 60, 2)), ..sched };
    assert_eq!(kept(&later, &short, now + H).lock_short, 0);
    // A new date on an old state. This device saw root 9 at `now`; a snapshot dated two hours later or more
    // must hold 9 or newer.
    let seen = [(now - 10 * H, 4), (now, 9)];
    let shot = |taken: u64, generation: u64| [Shot { number: 41, generation, lock_until: 0, taken: Some(taken) }];
    assert_eq!(stale(&shot(now + CLOCKS_APART, 9), &seen), None);
    assert_eq!(stale(&shot(now + CLOCKS_APART, 8), &seen), Some(Stale { number: 41, holds: 8, seen: 9 }));
    // Dated inside the two hours the clocks may be apart: held to the root seen before, not to 9.
    assert_eq!(stale(&shot(now + CLOCKS_APART - 1, 8), &seen), None);
    assert_eq!(stale(&shot(now + CLOCKS_APART - 1, 3), &seen), Some(Stale { number: 41, holds: 3, seen: 4 }));
    // Dated before this device ever looked: nothing is known. A device's snapshot is not the node's.
    assert_eq!(stale(&shot(now - 11 * H, 1), &seen), None);
    assert_eq!(stale(&[Shot { number: 3, generation: 1, lock_until: 0, taken: None }], &seen), None);
    // The real node's snapshot is not stale against the roots this device kept while it ran.
    let kept_roots = std::fs::read_to_string(state.0.join("roots")).unwrap();
    assert!(kept_roots.lines().count() >= 1, "{kept_roots:?}");
    assert_eq!(node.run(|s| schedule_kept(s, &cfg(&state.0))).unwrap().unwrap().1.stale, None);

    // A node's own schedule (the owner set none) is held to its lock for every snapshot.
    let own = Sched { set: None, ..sched };
    assert_eq!(kept(&own, &short, now + H).lock_short, 24 * H);
}

#[test]
fn files_are_fetched_as_a_snapshot_holds_them_and_nothing_is_restored() {
    // Not the owner: a device that reads the namespace is enough.
    let node = Served::start_with(Volume { snapshot: true, owner: false }, Some(1_800_000_000));
    let (state, folder) = (Dir::new("ps-state"), Dir::new("ps-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("report.txt", b"the first wording");
    folder.write("photos/one.bin", &big());
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| snapshot(s, &cfg(&state.0), 2, 0)).unwrap();

    // Since the snapshot: one file rewritten, one removed, one new.
    folder.write("report.txt", b"a second wording, longer than the first");
    std::fs::remove_file(folder.0.join("photos/one.bin")).unwrap();
    node.run(|s| remove(s, &cfg(&state.0), "photos/one.bin")).unwrap();
    folder.write("new.txt", b"written after the snapshot");
    let p = node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    assert!(p.skipped.is_empty(), "{:?}", p.skipped);

    // The snapshot's files, in a folder of their own.
    let old = Dir::new("ps-old");
    let got = node.run(|s| pull_snapshot(s, &cfg(&state.0), 2, &old.0, None)).unwrap();
    assert!(got.refused.is_empty(), "{:?}", got.refused);
    let mut names: Vec<&str> = got.files.iter().map(|f| f.0.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["photos/one.bin", "report.txt"]);
    assert_eq!(old.read("report.txt"), b"the first wording");
    assert_eq!(old.read("photos/one.bin"), big());
    assert!(!old.0.join("new.txt").exists());

    // Nothing was restored: the node, the index and the folder are those of now.
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    assert!(c.findings.is_empty(), "{:?}", c.findings);
    let now = Dir::new("ps-now");
    let p = node.run(|s| pull(s, &cfg(&state.0), &now.0)).unwrap();
    assert!(p.refused.is_empty());
    assert_eq!(now.read("report.txt"), b"a second wording, longer than the first");
    assert_eq!(now.read("new.txt"), b"written after the snapshot");
    assert!(!now.0.join("photos/one.bin").exists());

    // One file by its name; a name the snapshot does not hold.
    let one = Dir::new("ps-one");
    let got = node.run(|s| pull_snapshot(s, &cfg(&state.0), 2, &one.0, Some("report.txt"))).unwrap();
    assert_eq!(got.files.len(), 1);
    assert_eq!(one.read("report.txt"), b"the first wording");
    assert!(!one.0.join("photos").exists());
    let none = Dir::new("ps-none");
    assert!(node.run(|s| pull_snapshot(s, &cfg(&state.0), 2, &none.0, Some("new.txt"))).unwrap_err().contains("holds no file named new.txt"));

    // Never into a folder that holds something: not the folder of now, and not the one just filled.
    for full in [&folder.0, &old.0] {
        assert!(node.run(|s| pull_snapshot(s, &cfg(&state.0), 2, full, None)).unwrap_err().contains("is not empty"));
    }
    assert_eq!(std::fs::read(folder.0.join("report.txt")).unwrap(), b"a second wording, longer than the first");
    // No such snapshot.
    let missing = Dir::new("ps-missing");
    assert!(node.run(|s| pull_snapshot(s, &cfg(&state.0), 9, &missing.0, None)).is_err());

    // A device with another key gets nothing readable out of it.
    let stranger = Dir::new("ps-stranger");
    init(&stranger.0, &mut entropy()).unwrap();
    let out = Dir::new("ps-stranger-out");
    let got = node.run(|s| pull_snapshot(s, &cfg(&stranger.0), 2, &out.0, None)).unwrap();
    assert!(got.files.is_empty() && got.refused.len() == 2, "{got:?}");
    assert!(std::fs::read_dir(&out.0).unwrap().next().is_none(), "nothing is written");
}

#[test]
fn what_a_snapshot_holds_is_listed_against_now_and_read_back_whole_without_writing() {
    let node = Served::start_with(Volume { snapshot: true, owner: false }, Some(1_800_000_000));
    let (state, folder) = (Dir::new("sf-state"), Dir::new("sf-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("kept.txt", b"never touched again");
    folder.write("report.txt", b"the first wording");
    folder.write("photos/one.bin", &big());
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| snapshot(s, &cfg(&state.0), 4, 0)).unwrap();
    folder.write("report.txt", b"a second wording, longer than the first");
    std::fs::remove_file(folder.0.join("photos/one.bin")).unwrap();
    node.run(|s| remove(s, &cfg(&state.0), "photos/one.bin")).unwrap();
    folder.write("new.txt", b"written after the snapshot");
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();

    // Which file the snapshot has in which state, from the listings alone.
    let f = node.run(|s| snapshot_files(s, &cfg(&state.0), 4)).unwrap();
    assert!(f.refused.is_empty(), "{:?}", f.refused);
    let mut got: Vec<(&str, u64, Since)> = f.files.iter().map(|h| (h.name.as_str(), h.bytes, h.since)).collect();
    got.sort_unstable_by_key(|g| g.0);
    assert_eq!(got, [("kept.txt", 19, Since::Same), ("photos/one.bin", big().len() as u64, Since::Deleted), ("report.txt", 17, Since::Changed)]);
    assert_eq!(f.newer, 1, "new.txt is on the node and not in the snapshot");

    // Read back whole, nothing written anywhere.
    let before = std::fs::read(state.0.join("index")).unwrap();
    let v = node.run(|s| verify_snapshot(s, &cfg(&state.0), 4, None, None)).unwrap();
    assert!(v.refused.is_empty(), "{:?}", v.refused);
    assert_eq!((v.files.len(), v.of, v.bytes), (3, 3, 19 + 17 + big().len() as u64));
    assert_eq!(std::fs::read(state.0.join("index")).unwrap(), before);
    // One file by name, a name it does not hold, and a sample.
    let v = node.run(|s| verify_snapshot(s, &cfg(&state.0), 4, Some("photos/one.bin"), None)).unwrap();
    assert_eq!((v.files.len(), v.bytes), (1, big().len() as u64));
    assert!(node.run(|s| verify_snapshot(s, &cfg(&state.0), 4, Some("new.txt"), None)).unwrap_err().contains("holds no file named new.txt"));
    let v = node.run(|s| verify_snapshot(s, &cfg(&state.0), 4, None, Some((2, &mut entropy())))).unwrap();
    assert_eq!((v.files.len(), v.of), (2, 3));
    // No such snapshot.
    assert!(node.run(|s| snapshot_files(s, &cfg(&state.0), 9)).is_err());
    assert!(node.run(|s| verify_snapshot(s, &cfg(&state.0), 9, None, None)).is_err());

    // The commands of now are not moved by any of it.
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    assert!(c.findings.is_empty(), "{:?}", c.findings);

    // A device with another key: every file is refused, and that is a failed check, not an empty pass.
    let stranger = Dir::new("sf-stranger");
    init(&stranger.0, &mut entropy()).unwrap();
    let f = node.run(|s| snapshot_files(s, &cfg(&stranger.0), 4)).unwrap();
    assert!(f.files.is_empty() && f.refused.len() == 3, "{f:?}");
    let v = node.run(|s| verify_snapshot(s, &cfg(&stranger.0), 4, None, None)).unwrap();
    assert!(v.files.is_empty() && v.refused.len() == 3 && v.of == 3, "{v:?}");

    // Once the snapshot is deleted there is nothing to list or read.
    node.run(|s| drop_snapshot(s, &cfg(&state.0), 4)).unwrap();
    assert!(node.run(|s| verify_snapshot(s, &cfg(&state.0), 4, None, None)).is_err());
}

#[test]
fn one_old_file_is_put_back_from_a_snapshot_and_unsaved_changes_are_not_written_over() {
    let node = Served::start_with(Volume { snapshot: true, owner: false }, Some(1_800_000_000));
    let (state, folder) = (Dir::new("pb-state"), Dir::new("pb-folder"));
    init(&state.0, &mut entropy()).unwrap();
    folder.write("report.txt", b"the first wording");
    folder.write("other.txt", b"another file");
    folder.write("photos/one.bin", &big());
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| snapshot(s, &cfg(&state.0), 6, 0)).unwrap();
    folder.write("report.txt", b"a second wording, longer than the first");
    folder.write("other.txt", b"another file, changed and stored");
    std::fs::remove_file(folder.0.join("photos/one.bin")).unwrap();
    std::fs::remove_dir(folder.0.join("photos")).unwrap();
    node.run(|s| remove(s, &cfg(&state.0), "photos/one.bin")).unwrap();
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();

    // A changed file: the old bytes are in the folder and are the node's newest version.
    let p = node.run(|s| put_back(s, &cfg(&state.0), 6, "report.txt", &folder.0, &mut entropy())).unwrap();
    assert!(!p.same && p.from.3 == 17, "{p:?}");
    assert_eq!(p.pushed.stored.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["report.txt"], "that file and no other");
    assert_eq!(folder.read("report.txt"), b"the first wording");
    assert_eq!(folder.read("other.txt"), b"another file, changed and stored", "no other file is rolled back");
    // A deleted file comes back where it was.
    let p = node.run(|s| put_back(s, &cfg(&state.0), 6, "photos/one.bin", &folder.0, &mut entropy())).unwrap();
    assert_eq!(p.pushed.stored.len(), 1);
    assert_eq!(folder.read("photos/one.bin"), big());
    // Another device takes both as any new version.
    let (b_state, b_folder) = (Dir::new("pb-b-state"), Dir::new("pb-b-folder"));
    std::fs::copy(state.0.join("key"), b_state.0.join("key")).unwrap();
    let got = node.run(|s| pull(s, &cfg(&b_state.0), &b_folder.0)).unwrap();
    assert!(got.refused.is_empty(), "{:?}", got.refused);
    assert_eq!(b_folder.read("report.txt"), b"the first wording");
    assert_eq!(b_folder.read("photos/one.bin"), big());
    assert_eq!(b_folder.read("other.txt"), b"another file, changed and stored");

    // Already those bytes: nothing is stored.
    let p = node.run(|s| put_back(s, &cfg(&state.0), 6, "report.txt", &folder.0, &mut entropy())).unwrap();
    assert!(p.same && p.pushed.stored.is_empty());

    // A file with changes this device has not stored is not written over, and nothing is fetched.
    folder.write("other.txt", b"typed this morning, not stored yet");
    let e = node.run(|s| put_back(s, &cfg(&state.0), 6, "other.txt", &folder.0, &mut entropy())).unwrap_err();
    assert!(e.contains("has changes this device has not stored"), "{e}");
    assert_eq!(folder.read("other.txt"), b"typed this morning, not stored yet");
    // Once it is stored, the old version goes back over it; the morning's version stays in no snapshot, as said.
    node.run(|s| push(s, &cfg(&state.0), &folder.0, &mut entropy())).unwrap();
    node.run(|s| put_back(s, &cfg(&state.0), 6, "other.txt", &folder.0, &mut entropy())).unwrap();
    assert_eq!(folder.read("other.txt"), b"another file");

    // A name the snapshot does not hold, a name that is no name, a snapshot that is not there: nothing changes.
    for (number, name) in [(6, "never.txt"), (6, "../outside"), (9, "report.txt")] {
        assert!(node.run(|s| put_back(s, &cfg(&state.0), number, name, &folder.0, &mut entropy())).is_err(), "{number} {name}");
    }
    assert_eq!(folder.read("report.txt"), b"the first wording");
    assert!(!state.0.join("putback").exists(), "the side folder is gone");
    let c = node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    assert!(c.findings.is_empty(), "{:?}", c.findings);
}

/// A new device has nothing to compare a roster with. A node that makes up a household of its own, adds the
/// device and wraps a key it knows is taken by an unchecked join; with the head the enrolled device showed,
/// carried by the person, it is refused.
#[test]
fn a_roster_the_node_made_up_is_refused_by_a_join_that_checks_the_head_the_owner_carried() {
    use hsp_sync::members::{join_checked, roster_head};
    // The household's node, and the same node's keys on another disk holding a roster someone else made.
    let (honest, forging) = (Served::start(), Served::start());
    let (owner, intruder, new) = (Dir::new("fc-owner"), Dir::new("fc-intruder"), Dir::new("fc-new"));
    for (node, first) in [(&honest, &owner), (&forging, &intruder)] {
        init(&first.0, &mut entropy()).unwrap();
        node.run(|s| enrol(s, &cfg(&first.0), &mut entropy())).ok().unwrap();
    }
    // The new device is admitted by the owner, who is shown the roster's head. The other disk's roster
    // names the new device too: its keys are no secret, the node sees them when the owner admits it.
    let (keys, fingerprint) = request(&new.0, &mut entropy()).unwrap();
    honest.run(|s| admit(s, &cfg(&owner.0), &keys, &fingerprint, &mut entropy())).unwrap();
    forging.run(|s| admit(s, &cfg(&intruder.0), &keys, &fingerprint, &mut entropy())).unwrap();
    let head = roster_head(&owner.0).unwrap();
    assert_ne!(head, roster_head(&intruder.0).unwrap());

    // Three copies of the new device's state, one for each way it can go.
    // The newest namespace key a state holds, as its file writes it (the file's last field).
    let key_of = |d: &Dir| std::fs::read_to_string(d.0.join("key")).unwrap().split_whitespace().last().unwrap().to_string();
    let copy = |name: &str| {
        let d = Dir::new(name);
        std::fs::copy(new.0.join("device"), d.0.join("device")).unwrap();
        d
    };
    // Unchecked, it takes the made-up roster and a key the intruder holds.
    let fooled = copy("fc-fooled");
    assert_eq!(forging.run(|s| join(s, &cfg(&fooled.0))).unwrap(), 2);
    assert_eq!(key_of(&fooled), key_of(&intruder));
    assert_ne!(key_of(&fooled), key_of(&owner));
    // Checked, it is refused and nothing is taken: no key, no roster.
    let careful = copy("fc-careful");
    let e = forging.run(|s| join_checked(s, &cfg(&careful.0), &head)).unwrap_err();
    assert!(e.contains("not the one the enrolled device showed"), "{e}");
    assert!(!careful.0.join("key").exists() && !careful.0.join("roster").exists() && !careful.0.join("chain").exists());
    // The same state then joins the household's node with the same head.
    assert_eq!(honest.run(|s| join_checked(s, &cfg(&careful.0), &head)).unwrap(), 2);
    assert_eq!(key_of(&careful), key_of(&owner));

    // A head shown before the roster grew still passes: a third device is admitted, then the second joins.
    let (late, third) = (copy("fc-late"), Dir::new("fc-third"));
    let (keys3, fingerprint3) = request(&third.0, &mut entropy()).unwrap();
    honest.run(|s| admit(s, &cfg(&owner.0), &keys3, &fingerprint3, &mut entropy())).unwrap();
    assert_eq!(honest.run(|s| join_checked(s, &cfg(&late.0), &head)).unwrap(), 3);
    // A head that is not one: refused before the node is asked for anything of the roster.
    let other = format!("{}{}", &head[..head.len() - 1], if head.ends_with('0') { '1' } else { '0' });
    for bad in ["", "2", "0-00", "2-zz", &head[..head.len() - 1], other.as_str()] {
        let fresh = copy("fc-bad");
        assert!(honest.run(|s| join_checked(s, &cfg(&fresh.0), bad)).is_err(), "{bad}");
        assert!(!fresh.0.join("key").exists());
    }
}

/// Every device is lost and the owner has the recovery key. Its public half is in the roster the node
/// stores, so a node can make up a roster that names it and wrap a key of its own to it. A recovery that
/// checks nothing but the key takes that; one that also has a ROSTER line the owner kept refuses it.
#[test]
fn a_roster_the_node_made_up_around_the_recovery_key_is_refused_when_the_owner_kept_a_head() {
    use hsp_sync::members::{recover_checked, roster_head};
    let (honest, forging) = (Served::start(), Served::start());
    let (owner, intruder) = (Dir::new("r-owner"), Dir::new("r-intruder"));
    init(&owner.0, &mut entropy()).unwrap();
    let recovery = honest.run(|s| enrol(s, &cfg(&owner.0), &mut entropy())).ok().unwrap().recovery;
    let head = roster_head(&owner.0).unwrap();
    assert!(head.starts_with("2-"), "the head `enrol` shows: the first device and the recovery key");
    // The roster grows after the owner wrote the head down.
    let second = Dir::new("r-second");
    let (keys, fingerprint) = request(&second.0, &mut entropy()).unwrap();
    honest.run(|s| admit(s, &cfg(&owner.0), &keys, &fingerprint, &mut entropy())).unwrap();

    // The other disk: a household of the intruder's, to which it adds the owner's recovery key (public, read
    // from the roster) and wraps its own namespace key to it.
    init(&intruder.0, &mut entropy()).unwrap();
    forging.run(|s| enrol(s, &cfg(&intruder.0), &mut entropy())).ok().unwrap();
    let key_of = |d: &Dir| std::fs::read_to_string(d.0.join("key")).unwrap().split_whitespace().last().unwrap().to_string();
    let target = Keys::recovery(&hsp_client::keys::recovery_from_text(recovery.as_bytes()).unwrap()).public();
    let mut made_up = roster_in(&intruder);
    let entry = Entry::sign(&made_up, Kind::Recovery, &target, &device_of(&intruder));
    made_up.take(&entry).unwrap();
    let mut chain = std::fs::read(intruder.0.join("chain")).unwrap();
    chain.extend_from_slice(&entry);
    let theirs: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&key_of(&intruder)[2 * i..2 * i + 2], 16).unwrap()).collect();
    let wrapped = envelope::seal(&made_up, &device_of(&intruder), &target, 1, &Key::new(theirs.try_into().unwrap()), &[9; 32]).unwrap();
    forging.run(|s| overwrite(s, &cfg(&intruder.0), ROSTER, &chain)).unwrap();
    forging.run(|s| overwrite(s, &cfg(&intruder.0), KEYRING, &wrapped)).unwrap();

    let fresh = |name: &str| {
        let d = Dir::new(name);
        request(&d.0, &mut entropy()).unwrap();
        d
    };
    // With the recovery key alone, the new device takes the intruder's key.
    let fooled = fresh("r-fooled");
    forging.run(|s| recover(s, &cfg(&fooled.0), &recovery, &mut entropy())).unwrap();
    assert_eq!(key_of(&fooled), key_of(&intruder));
    // With the head the owner kept, it is refused, and nothing is taken or written.
    let careful = fresh("r-careful");
    let e = forging.run(|s| recover_checked(s, &cfg(&careful.0), &recovery, &head, &mut entropy())).unwrap_err();
    assert!(e.contains("not the one the enrolled device showed"), "{e}");
    assert!(!careful.0.join("key").exists() && !careful.0.join("chain").exists());
    // The same state recovers on the household's node with the same head, old as it is.
    assert_eq!(honest.run(|s| recover_checked(s, &cfg(&careful.0), &recovery, &head, &mut entropy())), Ok((3, 1)));
    assert_eq!(key_of(&careful), key_of(&owner));
    // A head that is not one is refused before anything is asked.
    let other = fresh("r-other");
    assert!(honest.run(|s| recover_checked(s, &cfg(&other.0), &recovery, "2-zz", &mut entropy())).is_err());
    assert!(!other.0.join("key").exists());
}

/// The same made-up roster, and the owner has the recovery key and nothing else on paper. The key signed
/// where the roster stood when it was made, and the node keeps that record: a roster that does not pass
/// through the point is refused, a node without the record is refused, and nobody but the key makes one.
#[test]
fn the_recovery_key_alone_refuses_a_roster_the_node_made_up_around_it() {
    use hsp_client::keys::{anchor, ANCHOR};
    use hsp_sync::members::{record, recover_checked, recover_signed, roster_head, ANCHORS};
    let (honest, forging) = (Served::start(), Served::start());
    let (owner, intruder) = (Dir::new("k-owner"), Dir::new("k-intruder"));
    init(&owner.0, &mut entropy()).unwrap();
    let recovery = honest.run(|s| enrol(s, &cfg(&owner.0), &mut entropy())).ok().unwrap().recovery;
    let head = roster_head(&owner.0).unwrap();
    let theirs = honest.run(|s| record(s, &cfg(&owner.0), ANCHORS)).unwrap().unwrap();
    assert_eq!(theirs.len(), ANCHOR, "one record, written by `enrol`");
    // The roster grows after the key was made.
    let second = Dir::new("k-second");
    let (keys, fingerprint) = request(&second.0, &mut entropy()).unwrap();
    honest.run(|s| admit(s, &cfg(&owner.0), &keys, &fingerprint, &mut entropy())).unwrap();

    // The intruder's household on another disk, with the owner's recovery key added and a key of its own
    // wrapped to it.
    init(&intruder.0, &mut entropy()).unwrap();
    forging.run(|s| enrol(s, &cfg(&intruder.0), &mut entropy())).ok().unwrap();
    let key_of = |d: &Dir| std::fs::read_to_string(d.0.join("key")).unwrap().split_whitespace().last().unwrap().to_string();
    let target = Keys::recovery(&hsp_client::keys::recovery_from_text(recovery.as_bytes()).unwrap()).public();
    let mut made_up = roster_in(&intruder);
    let entry = Entry::sign(&made_up, Kind::Recovery, &target, &device_of(&intruder));
    made_up.take(&entry).unwrap();
    let mut chain = std::fs::read(intruder.0.join("chain")).unwrap();
    chain.extend_from_slice(&entry);
    let its_key: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&key_of(&intruder)[2 * i..2 * i + 2], 16).unwrap()).collect();
    let wrapped = envelope::seal(&made_up, &device_of(&intruder), &target, 1, &Key::new(its_key.try_into().unwrap()), &[9; 32]).unwrap();
    forging.run(|s| overwrite(s, &cfg(&intruder.0), ROSTER, &chain)).unwrap();
    forging.run(|s| overwrite(s, &cfg(&intruder.0), KEYRING, &wrapped)).unwrap();

    let fresh = |name: &str| {
        let d = Dir::new(name);
        request(&d.0, &mut entropy()).unwrap();
        d
    };
    let untouched = |d: &Dir| !d.0.join("key").exists() && !d.0.join("chain").exists();
    let careful = fresh("k-careful");
    // The forging node holds the intruder's own record, signed by the intruder's recovery key: not this key's.
    let e = forging.run(|s| recover_signed(s, &cfg(&careful.0), &recovery, &mut entropy())).unwrap_err();
    assert!(e.contains("holds no record signed by this recovery key"), "{e}");
    // A record for the made-up roster signed by the intruder's device, with or without the owner's beside it.
    let forged = anchor::sign(&made_up, &device_of(&intruder));
    forging.run(|s| overwrite(s, &cfg(&intruder.0), ANCHORS, &forged)).unwrap();
    let e = forging.run(|s| recover_signed(s, &cfg(&careful.0), &recovery, &mut entropy())).unwrap_err();
    assert!(e.contains("holds no record signed by this recovery key"), "{e}");
    // The owner's real record, copied from the household's node (it is not secret): the made-up roster does
    // not pass through the point it names.
    forging.run(|s| overwrite(s, &cfg(&intruder.0), ANCHORS, &[forged.as_slice(), theirs.as_slice()].concat())).unwrap();
    let e = forging.run(|s| recover_signed(s, &cfg(&careful.0), &recovery, &mut entropy())).unwrap_err();
    assert!(e.contains("does not pass through the point the recovery key signed"), "{e}");
    assert!(untouched(&careful));
    // With a ROSTER line as well, the record is still asked: the same refusal, by its own name.
    let made_up_head = format!("{}-{}", made_up.head().0, made_up.head().1.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let e = forging.run(|s| recover_checked(s, &cfg(&careful.0), &recovery, &made_up_head, &mut entropy())).unwrap_err();
    assert!(e.contains("does not pass through the point the recovery key signed"), "{e}");
    assert!(untouched(&careful));

    // The household's node, the key alone: the roster has grown since and still passes.
    assert_eq!(honest.run(|s| recover_signed(s, &cfg(&careful.0), &recovery, &mut entropy())), Ok((3, 1)));
    assert_eq!(key_of(&careful), key_of(&owner));

    // A device with a session damages the record: the key alone stops and says so, and does not fall back.
    // The ROSTER line is the second way.
    let mut damaged = theirs.clone();
    damaged[50] ^= 1;
    honest.run(|s| overwrite(s, &cfg(&owner.0), ANCHORS, &damaged)).unwrap();
    let late = fresh("k-late");
    let e = honest.run(|s| recover_signed(s, &cfg(&late.0), &recovery, &mut entropy())).unwrap_err();
    assert!(e.contains("holds no record signed by this recovery key") && e.contains("recover --roster"), "{e}");
    assert!(untouched(&late));
    assert_eq!(honest.run(|s| recover_checked(s, &cfg(&late.0), &recovery, &head, &mut entropy())), Ok((4, 1)));

    // The repair for a lost record is a new recovery key: it signs a record of its own, and the old key's
    // is gone with it.
    let (newer, _) = honest.run(|s| new_recovery(s, &cfg(&owner.0), &mut entropy())).unwrap();
    let records = honest.run(|s| record(s, &cfg(&owner.0), ANCHORS)).unwrap().unwrap();
    assert_eq!(records.len(), ANCHOR);
    let last = fresh("k-last");
    assert!(honest.run(|s| recover_signed(s, &cfg(&last.0), &recovery, &mut entropy())).is_err());
    assert!(untouched(&last));
    assert_eq!(honest.run(|s| recover_signed(s, &cfg(&last.0), &newer, &mut entropy())), Ok((5, 2)));
}

/// Tests run side by side and share the temporary folder: two that name a folder alike write into each
/// other's state. (`j-third` was used by two tests from #3020 to #3025 and failed one of them in CI.)
#[test]
fn no_two_tests_name_a_folder_alike() {
    let source = include_str!("sync.rs");
    let mut seen = std::collections::BTreeSet::new();
    for opener in ["Dir::new(\"", "copy(\"", "fresh(\""] {
        for rest in source.split(opener).skip(1) {
            let name = rest.split('"').next().unwrap();
            assert!(seen.insert(name.to_string()), "the folder name {name} is used twice");
        }
    }
    assert!(seen.len() > 50);
}

/// A device that was away when another was revoked keeps the shorter roster. Served the chain cut before the
/// revocation, it goes on sealing under the old key, which the revoked device holds. A checkpoint names the
/// roster's length when it was signed: a device that holds one from a member, carried by hand, refuses a
/// chain shorter than that.
#[test]
fn a_roster_cut_before_a_revocation_is_refused_by_a_device_that_holds_a_members_checkpoint() {
    use hsp_sync::members::{carry, take_carried};
    let node = Served::start();
    let (a, away, told, gone) = (Dir::new("cut-a"), Dir::new("cut-away"), Dir::new("cut-told"), Dir::new("cut-gone"));
    init(&a.0, &mut entropy()).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    let mut prints = vec![];
    for state in [&away, &told, &gone] {
        let (keys, fingerprint) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
        node.run(|s| join(s, &cfg(&state.0))).unwrap();
        prints.push(fingerprint);
    }
    let folder = Dir::new("cut-folder");
    folder.write("one.txt", b"before the revocation");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    for state in [&away, &told, &gone] {
        node.run(|s| check(s, &cfg(&state.0), false)).unwrap();
    }
    let before = std::fs::read(gone.0.join("chain")).unwrap();
    let epoch_of = |d: &Dir| std::fs::read_to_string(d.0.join("key")).unwrap().lines().count();

    // The last device is revoked; the first stores under the new epoch and signs what it saw.
    node.run(|s| revoke(s, &cfg(&a.0), &prints[2], &mut entropy())).unwrap();
    folder.write("two.txt", b"after the revocation");
    node.run(|s| push(s, &cfg(&a.0), &folder.0, &mut entropy())).unwrap();
    let carried = carry(&cfg(&a.0)).unwrap();
    // One device is handed that by its owner; the other is not.
    assert_eq!(take_carried(&cfg(&told.0), &carried.text).unwrap().refused, 0);

    // The revoked device still has a session: it writes the roster back as it was, and takes away the
    // envelopes of the new epoch and the checkpoints.
    node.run(|s| overwrite(s, &cfg(&gone.0), ROSTER, &before)).unwrap();
    node.run(|s| overwrite(s, &cfg(&gone.0), KEYRING, &[])).unwrap();
    node.run(|s| overwrite(s, &cfg(&gone.0), CHECKPOINTS, &[])).unwrap();

    // The device that holds a member's checkpoint stops: the chain is shorter than that member signed.
    let mine = Dir::new("cut-mine");
    mine.write("told.txt", b"not to be read by the revoked device");
    let e = node.run(|s| push(s, &cfg(&told.0), &mine.0, &mut entropy())).unwrap_err();
    assert!(e.contains("holds back"), "{e}");
    assert_eq!(epoch_of(&told), 1, "and it took nothing");
    // The device that holds none goes on under the old key: what a checkpoint by hand is for.
    let theirs = Dir::new("cut-theirs");
    theirs.write("away.txt", b"sealed under the key the revoked device holds");
    let p = node.run(|s| push(s, &cfg(&away.0), &theirs.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), epoch_of(&away)), (1, 1));

    // A member with the whole roster repairs; both then take the new epoch and store under it.
    node.run(|s| repair(s, &cfg(&a.0), &mut entropy())).unwrap();
    let p = node.run(|s| push(s, &cfg(&told.0), &mine.0, &mut entropy())).unwrap();
    assert_eq!((p.stored.len(), epoch_of(&told)), (1, 2), "{p:?}");
}

/// Revoking a device ends its access at the node first (`docs/storage/revoked-device-access.md`): the node
/// answers none of its handshakes afterwards, so it writes over nothing. The node lets a device state only
/// its own number, so the one about to be revoked cannot have another removed in its place.
#[test]
fn a_revoked_device_is_removed_at_the_node_first_and_opens_no_session_again() {
    use hsp_sync::members::{link_object, remove_at_node, AtNode};
    let owner = Volume { snapshot: true, owner: true };
    let node = Served::start_with(owner, None);
    let (a, b, c, d) = (Dir::new("rm-a"), Dir::new("rm-b"), Dir::new("rm-c"), Dir::new("rm-d"));
    init(&a.0, &mut entropy()).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    let mut prints = vec![];
    for (paired, state) in [(2, &b), (3, &c), (4, &d)] {
        let (keys, fingerprint) = request(&state.0, &mut entropy()).unwrap();
        node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
        // Each joins in a session of its own, so the node knows each by a number of its own.
        node.run_as(paired, 60_000, |s| join(s, &cfg(&state.0))).unwrap().unwrap();
        prints.push(fingerprint);
    }
    let folder = Dir::new("rm-folder");
    folder.write("one.txt", b"before");
    node.run_as(3, 60_000, |s| push(s, &cfg(&c.0), &folder.0, &mut entropy())).unwrap().unwrap();
    // Every device shows with the number the node knows it by, so the owner sees beforehand that a revoke
    // can ask the node. The recovery key is no device.
    let listed = node.run(|s| hsp_sync::members::list(s, &cfg(&a.0))).unwrap();
    let number_at = |d: u8| common::number(Some(*KeyPair::from_seed(Seed::new([1; 32])).pk), &KeyPair::from_seed(Seed::new([d; 32])).pk);
    assert_eq!(listed.iter().filter(|m| !m.recovery).map(|m| m.at_node).collect::<Vec<_>>(), [Some(number_at(1)), Some(number_at(2)), Some(number_at(3)), Some(number_at(4))]);
    assert_eq!(listed.iter().find(|m| m.recovery).unwrap().at_node, None);
    // A link is no file: nothing of it comes back with the files.
    let out = Dir::new("rm-out");
    let got = node.run(|s| pull(s, &cfg(&a.0), &out.0)).unwrap();
    assert_eq!((got.files.len(), got.refused.len()), (1, 0), "{got:?}");

    // The device about to be revoked states the second device's number: in that device's object, and in
    // its own. The node takes neither.
    let number_of = |d: u8| common::number(Some(*KeyPair::from_seed(Seed::new([1; 32])).pk), &KeyPair::from_seed(Seed::new([d; 32])).pk);
    let lie = hsp_client::keys::binding::sign(&NODE, 1, &device_of(&c), number_of(2));
    for object in [link_object(number_of(2)), link_object(number_of(3))] {
        assert!(node.run_as(3, 60_000, |s| overwrite(s, &cfg(&c.0), object, &lie)).unwrap().is_err());
    }

    assert!(node.run(|s| remove_at_node(s, &cfg(&a.0), "AAAA-AAAA-AAAA-AAAA")).unwrap_err().contains("no device"));
    let mine = node.run(|s| hsp_sync::members::list(s, &cfg(&a.0))).unwrap().into_iter().find(|m| m.this_device).unwrap().fingerprint;
    assert!(node.run(|s| remove_at_node(s, &cfg(&a.0), &mine)).unwrap_err().contains("does not remove itself"));
    assert_eq!(node.run(|s| remove_at_node(s, &cfg(&a.0), &prints[1])), Ok(AtNode::Removed(number_of(3))));
    assert_eq!(node.run(|s| revoke(s, &cfg(&a.0), &prints[1], &mut entropy())), Ok((3, 2)));

    // The revoked device has no session and gets none: it cannot put the roster back or write over a record.
    assert!(node.run_as(3, 60_000, |s| overwrite(s, &cfg(&c.0), ROSTER, &[])).is_none());
    // The others go on, the second under the new epoch.
    folder.write("two.txt", b"after");
    let p = node.run_as(2, 60_000, |s| push(s, &cfg(&b.0), &folder.0, &mut entropy())).unwrap().unwrap();
    assert!(p.stored.iter().any(|f| f.0 == "two.txt"), "{p:?}");
    assert_eq!(std::fs::read_to_string(b.0.join("key")).unwrap().lines().count(), 2);

    // A state that knows no link for a device (it read none, and thinks it has read them all): the node is
    // not asked, and the shell says so. Once it reads the links again, the device is removed.
    std::fs::remove_file(a.0.join("bindings")).unwrap();
    assert_eq!(node.run(|s| remove_at_node(s, &cfg(&a.0), &prints[2])), Ok(AtNode::NoLink));
    assert!(node.run(|s| hsp_sync::members::list(s, &cfg(&a.0))).unwrap().iter().all(|m| m.at_node.is_none()), "and `members` says so beforehand");
    std::fs::remove_file(a.0.join("bindings-at")).unwrap();
    assert_eq!(node.run(|s| remove_at_node(s, &cfg(&a.0), &prints[2])), Ok(AtNode::Removed(number_of(4))));
    assert!(node.run_as(4, 60_000, |_| ()).is_none());
    // A device says its number again with `bind`, and the node holds it as before.
    assert_eq!(node.run_as(2, 60_000, |s| hsp_sync::members::bind(s, &cfg(&b.0))).unwrap(), Ok(Some(number_of(2))));
}

/// A node that gives the device no owner's right refuses the removal and nothing else changes.
#[test]
fn a_device_without_the_owners_right_removes_no_device_at_the_node() {
    use hsp_sync::members::{remove_at_node, AtNode};
    let node = Served::start();
    let (a, b) = (Dir::new("rd-a"), Dir::new("rd-b"));
    init(&a.0, &mut entropy()).unwrap();
    node.run(|s| enrol(s, &cfg(&a.0), &mut entropy())).ok().unwrap();
    let (keys, fingerprint) = request(&b.0, &mut entropy()).unwrap();
    node.run(|s| admit(s, &cfg(&a.0), &keys, &fingerprint, &mut entropy())).unwrap();
    node.run_as(2, 60_000, |s| join(s, &cfg(&b.0))).unwrap().unwrap();
    assert_eq!(node.run(|s| remove_at_node(s, &cfg(&a.0), &fingerprint)), Ok(AtNode::Denied));
    assert!(node.run_as(2, 60_000, |s| check(s, &cfg(&b.0), false)).unwrap().is_ok());
}
