// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The client against a node that lies. The storage threat model does not trust the node, so every answer and
//! every byte of bulk data is the adversary's to choose.
//!
//! Each trial runs a real exchange with `hsp-core` and changes some of what comes back: bits flipped, bytes
//! overwritten with extreme values, answers cut short or swapped for an earlier one, bulk data cut, grown or
//! replaced. Two things are asserted:
//!
//! 1. **The client never panics and never loops for ever.** Run in a debug build, so an arithmetic overflow
//!    is a failure too.
//! 2. **No wrong byte is ever accepted as the owner's.** A sealed object read through [`Opening`] gives the
//!    bytes that were stored or an error, and is whole only if every chunk came.
//!
//! The trials are fixed by their seeds: a failure names the seed that made it.
#![cfg(feature = "seal")]

use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_client::seal::{seal_manifest, sealed_len, Key, Opening, Place, Plain, Sealing, Wrap, MANIFEST_OVERHEAD};
use hsp_client::{Client, Download, Got, Listing, Sent, Snapshots, Source, Upload, Verify};
use hsp_core::{Authority, Core, Rights, Volume};

const WINDOW: u32 = 16;

struct Me;
impl Authority for Me {
    fn device(&self) -> u64 {
        1
    }
    fn rights(&self, _: u8, _: Option<&[u8]>) -> Rights {
        Rights { read: true, write: true, delete: true, status: true }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        Volume { snapshot: true, owner: false }
    }
}

struct Node {
    fs: Fs<'static, Ram>,
    core: Core<'static>,
    out: Vec<u8>,
    data_out: Vec<u8>,
}

fn node() -> Node {
    let blocks = 8192;
    let mut d = Ram::new(blocks);
    Fs::format(&mut d).unwrap();
    let bitmap = Box::leak(vec![0u64; hpsf::Space::words(blocks as u64)].into_boxed_slice());
    let block = Box::leak(Box::new([0u8; BLOCK]));
    let mut fs = Fs::mount(d, bitmap, block).unwrap();
    fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
    fs.forget_transfers().unwrap();
    let hashes = Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice());
    Node { fs, core: Core::new([7; 32], hashes), out: vec![0; 1400], data_out: vec![0; WINDOW as usize * BLOCK] }
}

impl Node {
    fn call(&mut self, msg: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let r = self.core.handle(&mut self.fs, &Me, 0, msg, data, &mut self.out, &mut self.data_out).expect("a direct engine never waits");
        (self.out[..r.len].to_vec(), self.data_out[..r.data].to_vec())
    }
}

/// xorshift64*: the trials' only source of choices.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

/// What a lying node does to one answer and its bulk data. `earlier`: answers it gave before.
fn lie(r: &mut Rng, answer: &mut Vec<u8>, data: &mut Vec<u8>, earlier: &[Vec<u8>]) {
    // About one answer in three is changed; the others are honest, so the exchange gets somewhere.
    if r.below(3) != 0 {
        return;
    }
    match r.below(10) {
        0 | 1 if !answer.is_empty() => {
            let i = r.below(answer.len());
            answer[i] ^= 1 << r.below(8);
        }
        2 if !answer.is_empty() => {
            let i = r.below(answer.len());
            answer[i] = r.next() as u8;
        }
        // A run of 0xff: the largest numbers and lengths the encoding has.
        3 if !answer.is_empty() => {
            let i = r.below(answer.len());
            let n = (1 + r.below(9)).min(answer.len() - i);
            answer[i..i + n].fill(0xff);
        }
        4 => answer.truncate(r.below(answer.len() + 1)),
        5 if !earlier.is_empty() => *answer = earlier[r.below(earlier.len())].clone(),
        6 if !data.is_empty() => {
            let i = r.below(data.len());
            data[i] ^= 1 << r.below(8);
        }
        7 => data.truncate(r.below(data.len() + 1)),
        8 => data.extend(std::iter::repeat_n(r.next() as u8, r.below(2 * BLOCK))),
        _ => {
            let n = r.below(answer.len() + 1);
            *answer = (0..n).map(|_| r.next() as u8).collect();
        }
    }
}

struct File<'f>(&'f [u8], usize);
impl Plain for File<'_> {
    fn len(&self, index: u16) -> usize {
        self.0.chunks(self.1).nth(index as usize).map_or(0, <[u8]>::len)
    }
    fn read(&mut self, index: u16, out: &mut [u8]) {
        out.copy_from_slice(self.0.chunks(self.1).nth(index as usize).unwrap());
    }
}

const CHUNK: usize = 9_000;
const OBJECT: u32 = 5;

fn keys() -> (Key, Key, Place) {
    (Key::new([11; 32]), Key::new([22; 32]), Place { namespace: 1, object: OBJECT, generation: 1 })
}

/// A node holding one sealed object of 5 chunks (3 blocks each sealed, the last shorter), and its plaintext.
fn stored() -> (Node, Vec<u8>) {
    let file: Vec<u8> = (0..4 * CHUNK + 777).map(|i| (i as u32).wrapping_mul(2_246_822_519).to_le_bytes()[2]).collect();
    let chunks = file.chunks(CHUNK).count() as u16;
    let (namespace_key, object_key, place) = keys();
    let mut n = node();
    let mut buf = vec![0u8; sealed_len(CHUNK)];
    let mut hashes = vec![[0u8; 32]; chunks as usize];
    let mut src = Sealing::new(File(&file, CHUNK), &object_key, place, chunks, &mut buf);
    let mut u = Upload::new(Client::new(1), OBJECT, 0, WINDOW, b"", &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
    loop {
        if u.at_commit() {
            let content = src.content().unwrap();
            let mut manifest = vec![0u8; 4 + MANIFEST_OVERHEAD];
            seal_manifest(&Wrap { namespace_key: &namespace_key, epoch: 1, salt: &[9; 32] }, &object_key, &place, &content, b"name", &mut manifest).unwrap();
            u.set_manifest(Box::leak(manifest.into_boxed_slice()));
        }
        let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
        let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
        if let Sent::Done { generation } = u.answer(&answer).unwrap() {
            assert_eq!(generation, 1);
            break;
        }
    }
    (n, file)
}

#[test]
fn no_wrong_byte_of_a_sealed_object_is_accepted_from_a_lying_node() {
    let (mut n, file) = stored();
    let (namespace_key, _, place) = keys();
    let truth: Vec<&[u8]> = file.chunks(CHUNK).collect();
    let (mut whole, mut refused, mut chunks_opened) = (0, 0, 0);
    for seed in 1..=4000u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut d = Download::new(Client::new(1), OBJECT, WINDOW);
        let mut msg = vec![0u8; 256];
        let (mut earlier, mut opening, mut part, mut opened): (Vec<Vec<u8>>, Option<Opening>, Vec<u8>, usize) = (vec![], None, vec![], 0);
        let mut ended_clean = false;
        // A lying node can make the client ask again; it cannot make one download take more requests than this
        // without the client giving up, unless it also answers `BUSY` for ever, which only wastes its own time.
        for _ in 0..400 {
            let Ok(Some(s)) = d.next(&mut msg) else {
                ended_clean = true;
                break;
            };
            let (mut answer, mut data) = n.call(&msg[..s.msg], &[]);
            let honest = answer.clone();
            lie(&mut r, &mut answer, &mut data, &earlier);
            earlier.push(honest);
            match d.answer(&answer, &data) {
                Ok(Got::Info { manifest, .. }) => {
                    let mut m = manifest.to_vec();
                    match Opening::new(&namespace_key, &place, &mut m) {
                        Ok((o, name)) => {
                            assert_eq!(name, b"name", "seed {seed}: a manifest opened with other bytes");
                            opening = Some(o);
                        }
                        Err(_) => break,
                    }
                }
                Ok(Got::Part { index, at, last }) => {
                    if at == 0 {
                        part.clear();
                    }
                    part.extend(&data);
                    if last {
                        let Some(o) = opening.as_mut() else { break };
                        match o.chunk(index, &mut part) {
                            Ok(got) => {
                                assert!(got == truth[index as usize], "seed {seed}: chunk {index} opened with other bytes");
                                opened += 1;
                                chunks_opened += 1;
                            }
                            Err(_) => break,
                        }
                    }
                }
                Err(_) => {}
            }
        }
        match opening.map(Opening::finish) {
            Some(Ok(())) => {
                assert!(opened == truth.len() && ended_clean, "seed {seed}: whole with {opened} chunks");
                whole += 1;
            }
            _ => refused += 1,
        }
    }
    // Not vacuous: some downloads got through between the lies, most were stopped, and chunks were opened.
    assert!(whole > 20 && refused > 2000 && chunks_opened > 2000, "{whole} whole, {refused} refused, {chunks_opened} chunks");
}

struct Chunks(Vec<Vec<u8>>);
impl Source for Chunks {
    fn blocks(&self, index: u16) -> u32 {
        (self.0[index as usize].len() / BLOCK) as u32
    }
    fn read(&mut self, index: u16, at: u32, out: &mut [u8]) {
        let from = at as usize * BLOCK;
        out.copy_from_slice(&self.0[index as usize][from..from + out.len()]);
    }
}

#[test]
fn lists_checks_and_uploads_survive_a_lying_node() {
    use hsp_client::{deleted, snapshot_gone, snapshot_made, snapshot_restored, status};
    let (mut n, _) = stored();
    // Something to list: a few more objects and two snapshots.
    let mut client = Client::new(1);
    let mut msg = vec![0u8; 1024];
    for number in [1u8, 2] {
        let (len, request) = client.create_snapshot(&mut msg, number, 0, &[number; 300]).unwrap();
        snapshot_made(&n.call(&msg[..len], &[]).0, request).unwrap();
    }
    let mut ends = [0usize; 4];
    for seed in 1..=3000u64 {
        let mut r = Rng(seed.wrapping_mul(0xd6e8_feb8_6659_fd93) | 1);
        let mut earlier: Vec<Vec<u8>> = vec![];
        let mut said = |n: &mut Node, r: &mut Rng, msg: &[u8], bulk: &[u8]| {
            let (mut answer, mut data) = n.call(msg, bulk);
            let honest = answer.clone();
            lie(r, &mut answer, &mut data, &earlier);
            earlier.push(honest);
            answer
        };
        // The list of objects.
        let mut l = Listing::new(Client::new(1), 0);
        let mut steps = 0;
        while let Ok(Some(len)) = l.next(&mut msg) {
            steps += 1;
            if steps > 100 {
                break;
            }
            let a = said(&mut n, &mut r, &msg[..len], &[]);
            match l.answer(&a) {
                Ok(page) => {
                    // An entry is at most what the answer held.
                    for e in page {
                        assert!(e.manifest.len() <= a.len());
                    }
                }
                Err(_) => {}
            }
        }
        ends[0] += usize::from(steps <= 100);
        // The list of snapshots.
        let mut s = Snapshots::new(Client::new(1));
        let mut steps = 0;
        while let Ok(Some(len)) = s.next(&mut msg) {
            steps += 1;
            if steps > 100 {
                break;
            }
            let a = said(&mut n, &mut r, &msg[..len], &[]);
            if let Ok(page) = s.answer(&a) {
                for e in page {
                    assert!(e.label.len() <= a.len());
                }
            }
        }
        ends[1] += usize::from(steps <= 100);
        // The check of an object.
        let mut v = Verify::new(Client::new(1), OBJECT);
        let mut steps = 0;
        while let Ok(Some(len)) = v.next(&mut msg) {
            steps += 1;
            if steps > 100 {
                break;
            }
            let a = said(&mut n, &mut r, &msg[..len], &[]);
            let _ = v.answer(&a);
        }
        ends[2] += usize::from(steps <= 100);
        // The single answers, each read as every kind.
        let mut c = Client::new(1);
        let (len, request) = c.storage_status(&mut msg).unwrap();
        let a = said(&mut n, &mut r, &msg[..len], &[]);
        let _ = (status(&a, request), deleted(&a, request), snapshot_made(&a, request), snapshot_gone(&a, request), snapshot_restored(&a, request));
    }
    // A list whose cursor does not move on is refused, so no list runs for ever.
    assert_eq!(ends[..3], [3000, 3000, 3000]);
    // Uploads, fewer of them: each really writes. The node's lies are in its answers; what it stores is its own.
    for seed in 1..=150u64 {
        let mut r = Rng(seed.wrapping_mul(0xa076_1d64_78bd_642f) | 1);
        let mut src = Chunks(vec![vec![seed as u8; 2 * BLOCK], vec![!(seed as u8); BLOCK]]);
        let mut hashes = vec![[0u8; 32]; 2];
        let mut u = Upload::new(Client::new(1), 1000 + seed as u32, 0, WINDOW, b"a manifest", &mut hashes);
        let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
        let mut earlier: Vec<Vec<u8>> = vec![];
        for _ in 0..200 {
            let Ok(s) = u.next(&mut src, &mut msg, &mut bulk) else { break };
            let (mut answer, mut data) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
            let honest = answer.clone();
            lie(&mut r, &mut answer, &mut data, &earlier);
            earlier.push(honest);
            if let Ok(Sent::Done { .. }) = u.answer(&answer) {
                ends[3] += 1;
                break;
            }
        }
    }
    assert!(ends[3] > 5, "{} uploads got through between the lies", ends[3]);
}
