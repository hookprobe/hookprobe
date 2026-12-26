// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The node's disk after a sealed corpus was stored, searched for anything of the owner's
//! (`docs/storage/security-validation.md`, "Server disk inspection"; guarantee G1).
//!
//! A known corpus of files goes up sealed (`hsp_client::seal`), some of it is replaced, some deleted, and a
//! snapshot is taken, so the disk also holds what is no longer current. Then the whole disk image, and every
//! byte the client handed to the node on the way, is searched for:
//!
//! - any 12 bytes in a row of any file's contents, at any offset;
//! - any 12 bytes in a row of any file's name;
//! - any 12 bytes in a row of the namespace key or of any object key.
//!
//! Nothing may be found. **The search itself is checked:** the same corpus stored unsealed on a second node is
//! found there, every file and every name.
//!
//! What this is not: a real drive's image, a packet capture (there is no session layer here: "handed to the
//! node" is what a transport would be given to carry), or a review of the cipher. The keys are drawn from a
//! fixed seed, not from a device's generator, and no enrolment or key exchange exists to inspect.
#![cfg(feature = "seal")]

use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_client::seal::{seal_manifest, sealed_len, Key, Opening, Place, Plain, Sealing, Wrap, MANIFEST_OVERHEAD};
use hsp_client::{deleted, snapshot_made, Client, Download, Got, Sent, Source, Upload};
use hsp_core::{Authority, Core, Rights, Volume};
use std::collections::{HashMap, HashSet};

const WINDOW: u32 = 16;
/// The most plaintext in one chunk.
const CHUNK: usize = 60_000;
/// The length of the runs searched for.
const RUN: usize = 12;

struct Me;
impl Authority for Me {
    fn device(&self) -> u64 {
        1
    }
    fn rights(&self, _: u8, _: Option<&[u8]>) -> Rights {
        Rights { read: true, write: true, delete: true, status: true }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        Volume { snapshot: true, owner: true }
    }
}

struct Node {
    fs: Fs<'static, Ram>,
    core: Core<'static>,
    /// Every byte the client handed over: messages and bulk data.
    sent: Vec<u8>,
}

impl Node {
    fn new() -> Self {
        let blocks = 4096;
        let mut d = Ram::new(blocks);
        Fs::format(&mut d).unwrap();
        let bitmap = Box::leak(vec![0u64; hpsf::Space::words(blocks as u64)].into_boxed_slice());
        let block = Box::leak(Box::new([0u8; BLOCK]));
        let mut fs = Fs::mount(d, bitmap, block).unwrap();
        fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
        fs.forget_transfers().unwrap();
        let hashes = Box::leak(vec![[0u8; 32]; 64].into_boxed_slice());
        Node { fs, core: Core::new([7; 32], hashes), sent: vec![] }
    }
    fn call(&mut self, msg: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        self.sent.extend_from_slice(msg);
        self.sent.extend_from_slice(data);
        let (mut out, mut data_out) = (vec![0u8; 1400], vec![0u8; WINDOW as usize * BLOCK]);
        let r = self.core.handle(&mut self.fs, &Me, 0, msg, data, &mut out, &mut data_out).expect("a direct engine never waits");
        (out[..r.len].to_vec(), data_out[..r.data].to_vec())
    }
    fn image(&mut self) -> Vec<u8> {
        self.fs.dev_mut().blocks.iter().flat_map(|b| b.iter().copied()).collect()
    }
}

/// A generator with a fixed seed (xorshift64*): the corpus and the keys are the same on every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        core::array::from_fn(|_| self.next().to_le_bytes()[5])
    }
}

/// One file of the corpus, in one version.
struct File {
    object: u32,
    name: Vec<u8>,
    data: Vec<u8>,
}

const WORDS: [&str; 16] = ["invoice", "passport", "salary", "diagnosis", "mortgage", "holiday", "password", "account", "address", "birthday", "contract", "insurance", "prescription", "statement", "signature", "family"];
const KINDS: [&str; 6] = ["tax-return", "bank-statement", "medical-record", "family-photo", "house-contract", "private-diary"];

/// File `object` in version `v`: text, a table, or bytes like a photo's, with nothing in it 12 bytes long that a
/// disk format would write by itself (no run of zeros).
fn file(rng: &mut Rng, object: u32, v: u32) -> File {
    let name = format!("{}-{:04}-v{}-{:08x}.{}", KINDS[object as usize % KINDS.len()], 2000 + object, v, rng.next() as u32, ["pdf", "txt", "jpg"][object as usize % 3]).into_bytes();
    let len = match object % 8 {
        0 => 30 + rng.next() as usize % 40,
        1..=4 => 2_000 + rng.next() as usize % 30_000,
        5 | 6 => CHUNK + rng.next() as usize % CHUNK,
        _ => 3 * CHUNK + rng.next() as usize % CHUNK,
    };
    // Every file begins with a line of its own, so each has runs no other file has.
    let mut data = Vec::with_capacity(len + 64);
    data.extend(format!("file {:016x}: ", rng.next()).bytes());
    while data.len() < len {
        match object % 3 {
            0 => data.extend(format!("{} {} of {} no. {}; ", WORDS[rng.next() as usize % 16], WORDS[rng.next() as usize % 16], WORDS[rng.next() as usize % 16], rng.next() % 1_000_000).bytes()),
            1 => data.extend(format!("{:>10},{:>10},{}\n", rng.next() % 100_000, rng.next() % 100_000, WORDS[rng.next() as usize % 16]).bytes()),
            _ => data.extend(rng.bytes::<32>().map(|b| b | 1)),
        }
    }
    data.truncate(len);
    File { object, name, data }
}

struct Chunked<'f>(&'f [u8]);
impl Plain for Chunked<'_> {
    fn len(&self, index: u16) -> usize {
        self.0.chunks(CHUNK).nth(index as usize).map_or(0, <[u8]>::len)
    }
    fn read(&mut self, index: u16, out: &mut [u8]) {
        out.copy_from_slice(self.0.chunks(CHUNK).nth(index as usize).unwrap());
    }
}

/// The keys the owner's devices hold, and every object key ever drawn.
struct Keys {
    namespace: [u8; 32],
    objects: Vec<[u8; 32]>,
}

/// `f` sealed and stored as generation `base + 1`.
fn put_sealed(n: &mut Node, rng: &mut Rng, keys: &mut Keys, f: &File, base: u64) -> u64 {
    let (object_key, salt) = (rng.bytes::<32>(), rng.bytes::<32>());
    keys.objects.push(object_key);
    let (namespace_key, object_key) = (Key::new(keys.namespace), Key::new(object_key));
    let place = Place { namespace: 1, object: f.object, generation: base + 1 };
    let chunks = f.data.chunks(CHUNK).count() as u16;
    let mut buf = vec![0u8; sealed_len(CHUNK)];
    let mut src = Sealing::new(Chunked(&f.data), &object_key, place, chunks, &mut buf);
    let mut hashes = vec![[0u8; 32]; chunks as usize];
    let mut u = Upload::new(Client::new(1), f.object, base, WINDOW, b"", &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
    let mut sealed_manifest = false;
    loop {
        if u.at_commit() && !sealed_manifest {
            let content = src.content().expect("every chunk was read");
            let mut manifest = vec![0u8; f.name.len() + MANIFEST_OVERHEAD];
            seal_manifest(&Wrap { namespace_key: &namespace_key, epoch: 1, salt: &salt }, &object_key, &place, &content, &f.name, &mut manifest).unwrap();
            // Leaked for the test: the upload borrows its manifest for as long as it lives.
            u.set_manifest(Box::leak(manifest.into_boxed_slice()));
            sealed_manifest = true;
        }
        let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
        let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
        if let Sent::Done { generation } = u.answer(&answer).unwrap() {
            return generation;
        }
    }
}

/// Whole blocks of plaintext: what a client without the end-to-end layer would send.
struct Clear(Vec<Vec<u8>>);
impl Source for Clear {
    fn blocks(&self, index: u16) -> u32 {
        (self.0[index as usize].len() / BLOCK) as u32
    }
    fn read(&mut self, index: u16, at: u32, out: &mut [u8]) {
        let from = at as usize * BLOCK;
        out.copy_from_slice(&self.0[index as usize][from..from + out.len()]);
    }
}

fn put_clear(n: &mut Node, f: &File, base: u64) -> u64 {
    let chunks: Vec<Vec<u8>> = f
        .data
        .chunks(CHUNK)
        .map(|c| {
            let mut c = c.to_vec();
            c.resize(c.len().div_ceil(BLOCK) * BLOCK, 0);
            c
        })
        .collect();
    let mut hashes = vec![[0u8; 32]; chunks.len()];
    let mut src = Clear(chunks);
    let mut u = Upload::new(Client::new(1), f.object, base, WINDOW, &f.name, &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
    loop {
        let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
        let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
        if let Sent::Done { generation } = u.answer(&answer).unwrap() {
            return generation;
        }
    }
}

/// The object read back: its generation, its stored manifest and its chunks as stored.
fn get(n: &mut Node, object: u32) -> (u64, Vec<u8>, Vec<Vec<u8>>) {
    let mut d = Download::new(Client::new(1), object, WINDOW);
    let mut msg = vec![0u8; 4096];
    let (mut generation, mut stored, mut chunks) = (0, vec![], vec![]);
    while let Some(s) = d.next(&mut msg).unwrap() {
        let (answer, data) = n.call(&msg[..s.msg], &[]);
        match d.answer(&answer, &data).unwrap() {
            Got::Info { generation: g, manifest, .. } => (generation, stored) = (g, manifest.to_vec()),
            Got::Part { at, .. } => {
                if at == 0 {
                    chunks.push(vec![]);
                }
                chunks.last_mut().unwrap().extend(&data);
            }
        }
    }
    (generation, stored, chunks)
}

/// What a run of [`RUN`] bytes belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Of {
    Contents(usize),
    Name(usize),
    Key,
}

fn run_at(bytes: &[u8]) -> u128 {
    let mut b = [0u8; 16];
    b[..RUN].copy_from_slice(&bytes[..RUN]);
    u128::from_le_bytes(b)
}

/// Every run of the owner's: of each file's contents and name (every version), and of each key.
fn secrets(files: &[File], keys: &Keys) -> HashMap<u128, Of> {
    let mut all = HashMap::new();
    for (i, f) in files.iter().enumerate() {
        for w in f.data.windows(RUN) {
            all.insert(run_at(w), Of::Contents(i));
        }
        for w in f.name.windows(RUN) {
            all.insert(run_at(w), Of::Name(i));
        }
    }
    for k in keys.objects.iter().chain([&keys.namespace]) {
        for w in k.windows(RUN) {
            all.insert(run_at(w), Of::Key);
        }
    }
    all
}

/// What of `secrets` is in `bytes`, at any offset.
fn found(bytes: &[u8], secrets: &HashMap<u128, Of>) -> HashSet<Of> {
    // A first sieve on the run's first three bytes, so most positions cost one bit.
    let mut sieve = vec![0u64; 1 << 18];
    for k in secrets.keys() {
        let h = (*k as usize) & 0xff_ffff;
        sieve[h >> 6] |= 1 << (h & 63);
    }
    let mut hits = HashSet::new();
    for w in bytes.windows(RUN) {
        let h = usize::from(w[0]) | usize::from(w[1]) << 8 | usize::from(w[2]) << 16;
        if sieve[h >> 6] >> (h & 63) & 1 == 1 {
            if let Some(of) = secrets.get(&run_at(w)) {
                hits.insert(*of);
            }
        }
    }
    hits
}

#[test]
fn nothing_of_the_owners_is_on_the_disk_or_in_what_the_node_was_handed() {
    const FILES: u32 = 24;
    let mut rng = Rng(0x5eed_d15c_0000_0001);
    let mut keys = Keys { namespace: rng.bytes(), objects: vec![] };
    let mut n = Node::new();
    // Every version of every file that ever went up.
    let mut files: Vec<File> = vec![];
    let mut current: HashMap<u32, (u64, usize)> = HashMap::new();
    for object in 0..FILES {
        let f = file(&mut rng, object, 1);
        assert_eq!(put_sealed(&mut n, &mut rng, &mut keys, &f, 0), 1);
        current.insert(object, (1, files.len()));
        files.push(f);
    }
    // A snapshot, so the first versions stay on the disk as history.
    let mut msg = vec![0u8; 256];
    let mut c = Client::new(1);
    let (len, request) = c.create_snapshot(&mut msg, 1, 0, b"before").unwrap();
    snapshot_made(&n.call(&msg[..len], &[]).0, request).unwrap();
    // Every third file replaced, every fourth deleted (their blocks are free now, and not wiped).
    for object in 0..FILES {
        if object % 3 == 0 {
            let f = file(&mut rng, object, 2);
            assert_eq!(put_sealed(&mut n, &mut rng, &mut keys, &f, 1), 2);
            current.insert(object, (2, files.len()));
            files.push(f);
        } else if object % 4 == 0 {
            let (len, request) = c.delete_object(&mut msg, object, 1).unwrap();
            deleted(&n.call(&msg[..len], &[]).0, request).unwrap();
            current.remove(&object);
        }
    }
    assert_eq!((files.len(), keys.objects.len(), current.len()), (32, 32, 20));
    let plain: usize = files.iter().map(|f| f.data.len()).sum();
    assert!(plain > 1_000_000, "a corpus of {plain} bytes");

    // The search. Before it, a check of the corpus itself: no run in it is one a disk writes unasked.
    let secrets = secrets(&files, &keys);
    assert!(!secrets.contains_key(&0), "no run of zeros in the corpus");
    let image = n.image();
    assert_eq!(image.len(), 4096 * BLOCK);
    assert_eq!(found(&image, &secrets), HashSet::new(), "on the disk");
    assert_eq!(found(&n.sent, &secrets), HashSet::new(), "in what the node was handed");
    assert!(n.sent.len() > plain, "{} bytes were handed over", n.sent.len());

    // The disk does hold the corpus: every current file comes back and opens to its bytes and its name.
    for (&object, &(generation, i)) in &current {
        let (g, mut stored, mut sealed) = get(&mut n, object);
        assert_eq!(g, generation);
        let (mut opening, name) = Opening::new(&Key::new(keys.namespace), &Place { namespace: 1, object, generation }, &mut stored).unwrap();
        assert_eq!(name, &files[i].name[..]);
        let mut back: Vec<u8> = vec![];
        for (at, chunk) in sealed.iter_mut().enumerate() {
            back.extend(opening.chunk(at as u16, chunk).unwrap());
        }
        assert_eq!(opening.finish(), Ok(()));
        assert!(back == files[i].data, "object {object}");
    }
    // What the node does see, by design: how many objects there are and each one's size to the block.
    let (_, _, sealed) = get(&mut n, 7);
    let f = &files[current[&7].1];
    assert_eq!(sealed.iter().map(Vec::len).sum::<usize>(), f.data.chunks(CHUNK).map(|c| sealed_len(c.len())).sum::<usize>());
}

#[test]
fn the_search_finds_the_same_corpus_stored_unsealed() {
    // The control: the same files and names, no end-to-end layer. The search must find every one, on the disk
    // and in what was handed over; without this, "nothing found" above would say nothing.
    const FILES: u32 = 24;
    let mut rng = Rng(0x5eed_d15c_0000_0001);
    let keys = Keys { namespace: rng.bytes(), objects: vec![] };
    let mut n = Node::new();
    let files: Vec<File> = (0..FILES).map(|object| file(&mut rng, object, 1)).collect();
    for f in &files {
        assert_eq!(put_clear(&mut n, f, 0), 1);
    }
    // Deleted files too: the node does not wipe what it frees.
    let mut msg = vec![0u8; 256];
    let mut c = Client::new(1);
    for object in (0..FILES).step_by(4) {
        let (len, request) = c.delete_object(&mut msg, object, 1).unwrap();
        deleted(&n.call(&msg[..len], &[]).0, request).unwrap();
    }
    let secrets = secrets(&files, &keys);
    // Two text files can share a run; it is counted for one of them. Every file has runs of its own.
    let owned: HashSet<Of> = secrets.values().copied().collect();
    let want_contents: HashSet<Of> = (0..files.len()).map(Of::Contents).collect();
    let want_names: HashSet<Of> = (0..files.len()).map(Of::Name).collect();
    assert!(want_contents.is_subset(&owned) && want_names.is_subset(&owned));
    let image = n.image();
    for (place, hits) in [("on the disk", found(&image, &secrets)), ("handed over", found(&n.sent, &secrets))] {
        assert!(!hits.contains(&Of::Key), "{place}: no key was used");
        let contents: HashSet<Of> = hits.iter().copied().filter(|h| matches!(h, Of::Contents(_))).collect();
        let names: HashSet<Of> = hits.iter().copied().filter(|h| matches!(h, Of::Name(_))).collect();
        if place == "handed over" {
            assert_eq!(contents, want_contents, "{place}: every file's contents");
            assert_eq!(names, want_names, "{place}: every file's name");
        } else {
            // On the disk: every file that was kept, whole. A deleted file's blocks are free and may have been
            // written over since, but the node wipes nothing: most are still there.
            let kept = |i: &usize| i % 4 != 0;
            assert!((0..files.len()).filter(kept).all(|i| contents.contains(&Of::Contents(i)) && names.contains(&Of::Name(i))), "{place}: every kept file");
            let left = (0..files.len()).filter(|i| !kept(i) && contents.contains(&Of::Contents(*i))).count();
            assert!(left >= 3, "{place}: the contents of {left} of 6 deleted files");
        }
    }
}
