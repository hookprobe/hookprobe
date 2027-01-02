// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The client against the node's own command core on the storage engine: an object up and down in 16-block
//! parts, answers lost on the way, damage on the way, a refused commit.
use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_client::{Client, Download, Error, Got, Sent, Source, Upload};
use hsp_core::{Authority, Core, Rights, Volume};

const WINDOW: u32 = 16;

struct Me(Volume);
impl Authority for Me {
    fn device(&self) -> u64 {
        1
    }
    fn rights(&self, _: u8, _: Option<&[u8]>) -> Rights {
        Rights { read: true, write: true, delete: true, status: true }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        self.0
    }
}

/// The node, with the kernel service's buffers: 16 blocks of bulk data each way, answers of 1,400 bytes.
struct Node {
    fs: Fs<'static, Ram>,
    core: Core<'static>,
    out: Vec<u8>,
    data_out: Vec<u8>,
    /// Commands the node has run.
    calls: usize,
    /// What the device may do to the whole volume.
    volume: Volume,
}

fn node() -> Node {
    let mut d = Ram::new(8192);
    Fs::format(&mut d).unwrap();
    mounted(d)
}

/// A node on a disk as it is.
fn mounted(d: Ram) -> Node {
    let blocks = d.blocks.len();
    let bitmap = Box::leak(vec![0u64; hpsf::Space::words(blocks as u64)].into_boxed_slice());
    let block = Box::leak(Box::new([0u8; BLOCK]));
    let mut fs = Fs::mount(d, bitmap, block).unwrap();
    fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
    fs.forget_transfers().unwrap();
    let hashes = Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice());
    Node { fs, core: Core::new([7; 32], hashes), out: vec![0; 1400], data_out: vec![0; WINDOW as usize * BLOCK], calls: 0, volume: Volume::default() }
}

impl Node {
    fn call(&mut self, msg: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert!(data.len() <= WINDOW as usize * BLOCK, "more bulk data than the service takes");
        self.calls += 1;
        let r = self.core.handle(&mut self.fs, &Me(self.volume), 0, msg, data, &mut self.out, &mut self.data_out).expect("a direct engine never waits");
        (self.out[..r.len].to_vec(), self.data_out[..r.data].to_vec())
    }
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

fn chunk(blocks: usize, seed: u8) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed).wrapping_add((i >> 12) as u8)).collect()
}

/// Run an upload. `trouble(k, bulk)` is asked before the `k`-th request goes out: it may damage the bulk data,
/// and it says whether the node's answer is lost.
fn up(n: &mut Node, client: Client, object: u32, base: u64, src: &mut Chunks, mut trouble: impl FnMut(usize, &mut [u8]) -> bool) -> (Result<u64, Error>, Client) {
    let mut hashes = vec![[0u8; 32]; src.0.len()];
    let mut u = Upload::new(client, object, base, WINDOW, b"a manifest", &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
    for k in 0.. {
        let s = match u.next(src, &mut msg, &mut bulk) {
            Ok(s) => s,
            Err(e) => return (Err(e), u.client()),
        };
        let lost = trouble(k, &mut bulk[..s.bulk]);
        let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
        if lost {
            continue;
        }
        match u.answer(&answer) {
            Ok(Sent::More) => {}
            Ok(Sent::Done { generation }) => return (Ok(generation), u.client()),
            Err(e) => return (Err(e), u.client()),
        }
    }
    unreachable!()
}

fn down(n: &mut Node, client: Client, object: u32, mut lost: impl FnMut(usize) -> bool) -> Result<(u64, Vec<u8>, Vec<Vec<u8>>), Error> {
    let mut d = Download::new(client, object, WINDOW);
    let mut msg = vec![0u8; 4096];
    let (mut generation, mut manifest, mut chunks) = (0, vec![], vec![]);
    let mut k = 0;
    while let Some(s) = d.next(&mut msg)? {
        let (answer, data) = n.call(&msg[..s.msg], &[]);
        k += 1;
        if lost(k) {
            continue;
        }
        match d.answer(&answer, &data)? {
            Got::Info { generation: g, manifest: m, .. } => (generation, manifest) = (g, m.to_vec()),
            Got::Part { index, at, .. } => {
                if at == 0 {
                    chunks.push(vec![]);
                }
                assert_eq!(index as usize + 1, chunks.len());
                chunks[index as usize].extend(&data);
            }
        }
    }
    Ok((generation, manifest, chunks))
}

#[test]
fn the_message_numbers_are_the_nodes() {
    use hsp_client::{code as c, msg as m};
    use hsp_core::{code, msg};
    assert_eq!([m::LIST_OBJECTS, m::BEGIN_PUT, m::PUT_CHUNK, m::COMMIT_OBJECT, m::RESUME_TRANSFER, m::ABORT_TRANSFER, m::GET_OBJECT, m::DELETE_OBJECT, m::VERIFY_OBJECT, m::GET_STORAGE_STATUS, m::CREATE_SNAPSHOT, m::RESTORE_SNAPSHOT, m::LIST_SNAPSHOTS, m::DELETE_SNAPSHOT, m::SET_QUOTA, m::SET_SCHEDULE], [msg::LIST_OBJECTS, msg::BEGIN_PUT, msg::PUT_CHUNK, msg::COMMIT_OBJECT, msg::RESUME_TRANSFER, msg::ABORT_TRANSFER, msg::GET_OBJECT, msg::DELETE_OBJECT, msg::VERIFY_OBJECT, msg::GET_STORAGE_STATUS, msg::CREATE_SNAPSHOT, msg::RESTORE_SNAPSHOT, msg::LIST_SNAPSHOTS, msg::DELETE_SNAPSHOT, msg::SET_QUOTA, msg::SET_SCHEDULE]);
    assert_eq!([c::FULL, c::UNAVAILABLE, c::BUSY, c::OUT_OF_ORDER, c::EXISTS, c::LOCKED, c::NO_CLOCK, c::QUOTA], [code::FULL, code::UNAVAILABLE, code::BUSY, code::OUT_OF_ORDER, code::EXISTS, code::LOCKED, code::NO_CLOCK, code::QUOTA]);
    assert_eq!(hsp_client::LABEL_MAX, hpsf::object::LABEL_MAX);
    assert_eq!((hsp_client::BLOCK, hsp_client::VERSION), (BLOCK, hsp_core::VERSION));
}

#[test]
fn an_object_goes_up_and_comes_down_in_parts() {
    let mut n = node();
    let mut src = Chunks(vec![chunk(1, 1), chunk(40, 2), chunk(1024, 3), chunk(3, 4)]);
    let (g, client) = up(&mut n, Client::new(1), 42, 0, &mut src, |_, _| false);
    assert_eq!(g, Ok(1));
    // 1 + 3 + 64 + 1 parts, a begin and a commit.
    assert_eq!(n.calls, 71);
    let (generation, manifest, chunks) = down(&mut n, client, 42, |_| false).unwrap();
    assert_eq!((generation, &manifest[..]), (1, &b"a manifest"[..]));
    assert!(chunks == src.0, "the bytes that went up");
    // A second generation of it, on the first.
    src.0[1] = chunk(40, 9);
    let (g, client) = up(&mut n, client, 42, 1, &mut src, |_, _| false);
    assert_eq!(g, Ok(2));
    assert!(down(&mut n, client, 42, |_| false).unwrap().2 == src.0);
}

#[test]
fn lost_answers_are_asked_again() {
    let mut n = node();
    let mut src = Chunks(vec![chunk(40, 2), chunk(100, 3)]);
    // Every third answer is lost, the commit's among them: the request goes again with the same number.
    let (g, client) = up(&mut n, Client::new(1), 7, 0, &mut src, |k, _| k % 3 == 2);
    assert_eq!(g, Ok(1));
    let (generation, _, chunks) = down(&mut n, client, 7, |k| k % 3 == 0).unwrap();
    assert_eq!(generation, 1);
    assert!(chunks == src.0);
}

#[test]
fn damage_on_the_way_up_is_found_and_the_transfer_given_up() {
    let mut n = node();
    let mut src = Chunks(vec![chunk(40, 2), chunk(100, 3)]);
    // One bit of the fifth request's bulk data (a part of the second chunk) changes after the client read it.
    let (r, client) = up(&mut n, Client::new(1), 7, 0, &mut src, |k, bulk| {
        if k == 5 {
            bulk[77] ^= 1;
        }
        false
    });
    assert_eq!(r, Err(Error::Hash(1)));
    // Nothing of it is there, and its place is free again: the same object goes up.
    assert_eq!(down(&mut n, client, 7, |_| false).err(), Some(Error::Refused(hsp_core::code::NOT_FOUND, None)));
    assert_eq!(up(&mut n, client, 7, 0, &mut src, |_, _| false).0, Ok(1));
}

#[test]
fn a_refused_commit_is_the_uploads_error() {
    let mut n = node();
    let mut src = Chunks(vec![chunk(3, 2)]);
    let (g, client) = up(&mut n, Client::new(1), 7, 0, &mut src, |_, _| false);
    assert_eq!(g, Ok(1));
    // Again on base 0: the object exists by now.
    let (r, _) = up(&mut n, client, 7, 0, &mut src, |_, _| false);
    assert!(matches!(r, Err(Error::Refused(..))), "{r:?}");
}

#[test]
fn an_answer_that_is_not_one_changes_nothing() {
    let mut hashes = [[0u8; 32]; 1];
    let mut u = Upload::new(Client::new(1), 7, 0, WINDOW, b"", &mut hashes);
    let mut src = Chunks(vec![chunk(1, 1)]);
    let (mut msg, mut bulk) = (vec![0u8; 512], vec![0u8; BLOCK]);
    let first = u.next(&mut src, &mut msg, &mut bulk).unwrap();
    let sent = msg[..first.msg].to_vec();
    for junk in [&b""[..], &[0xff; 9], &[0xa0]] {
        assert_eq!(u.answer(junk), Err(Error::Answer));
    }
    // The same request again, byte for byte.
    let again = u.next(&mut src, &mut msg, &mut bulk).unwrap();
    assert_eq!(&msg[..again.msg], &sent[..]);
}

/// The whole path: a file sealed on the client, stored by the node, read back and opened. The node holds no byte
/// of the file or of its manifest in the clear.
#[cfg(feature = "seal")]
#[test]
fn a_sealed_file_goes_through_the_node() {
    use hsp_client::seal::{open_chunk, open_manifest, seal_chunk, seal_manifest, sealed_len, Content, Key, Place, Tree, Wrap, CHUNK_MAX, MANIFEST_OVERHEAD};
    let file: Vec<u8> = (0..CHUNK_MAX + 300_000).map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[3]).collect();
    let name = b"name: holiday.jpg";
    let (namespace_key, object_key) = (Key::new([11; 32]), Key::new([22; 32]));
    let place = Place { namespace: 1, object: 77, generation: 1 };
    // Seal: two chunks (the largest, then the rest), and the manifest.
    let mut sealed = vec![];
    let mut tree = Tree::new();
    for (i, part) in file.chunks(CHUNK_MAX).enumerate() {
        tree.chunk(part).unwrap();
        let mut out = vec![0u8; sealed_len(part.len())];
        seal_chunk(&object_key, &place, i as u16, part, &mut out).unwrap();
        sealed.push(out);
    }
    let mut manifest = vec![0u8; name.len() + MANIFEST_OVERHEAD];
    seal_manifest(&Wrap { namespace_key: &namespace_key, epoch: 1, salt: &[9; 32] }, &object_key, &place, &Content { chunks: sealed.len() as u16, root: tree.root() }, name, &mut manifest).unwrap();
    // Up, as generation 1 of object 77.
    let mut n = node();
    let mut src = Chunks(sealed);
    let mut hashes = vec![[0u8; 32]; src.0.len()];
    let mut u = Upload::new(Client::new(1), 77, 0, WINDOW, &manifest, &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
    let generation = loop {
        let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
        let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
        if let Sent::Done { generation } = u.answer(&answer).unwrap() {
            break generation;
        }
    };
    assert_eq!(generation, place.generation);
    // Nothing of the file or its name is on the node's disk.
    let disk: Vec<u8> = n.fs.dev_mut().blocks.iter().flat_map(|b| b.iter().copied()).collect();
    assert!(!disk.windows(32).any(|w| w == &file[1000..1032] || w == &file[file.len() - 32..]));
    assert!(!disk.windows(name.len()).any(|w| w == name));
    // Down, and opened with the namespace key alone.
    let (generation, mut stored, mut chunks) = down(&mut n, u.client(), 77, |_| false).unwrap();
    let place = Place { namespace: 1, object: 77, generation };
    let (key, content, m) = open_manifest(&namespace_key, &place, &mut stored).unwrap();
    assert_eq!((content.chunks as usize, m), (chunks.len(), &name[..]));
    let mut back: Vec<u8> = vec![];
    let mut tree = Tree::new();
    for (i, c) in chunks.iter_mut().enumerate() {
        let plain = open_chunk(&key, &place, i as u16, c).unwrap();
        tree.chunk(plain).unwrap();
        back.extend(plain);
    }
    assert_eq!(tree.root(), content.root, "the root the manifest names");
    assert!(back == file, "the file");
}

/// Drive `u` to its end; returns the generation and how many requests of each kind went out.
fn finish(n: &mut Node, u: &mut Upload<'_>, src: &mut Chunks) -> (Result<u64, Error>, usize) {
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
    let mut sent = 0;
    loop {
        let s = match u.next(src, &mut msg, &mut bulk) {
            Ok(s) => s,
            Err(e) => return (Err(e), sent),
        };
        sent += 1;
        let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
        match u.answer(&answer) {
            Ok(Sent::More) => {}
            Ok(Sent::Done { generation }) => return (Ok(generation), sent),
            Err(e) => return (Err(e), sent),
        }
    }
}

#[test]
fn an_upload_is_taken_up_again_after_a_restart() {
    let mut n = node();
    let mut src = Chunks(vec![chunk(40, 1), chunk(100, 2), chunk(64, 3), chunk(5, 4)]);
    // The first client: the begin, chunk 0 (3 parts), and 4 of chunk 1's 7 parts. Then it is gone.
    let (transfer, token, client) = {
        let mut hashes = vec![[0u8; 32]; 4];
        let mut u = Upload::new(Client::new(1), 7, 0, WINDOW, b"m", &mut hashes);
        assert!(u.transfer().is_none(), "no transfer before the node began one");
        let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
        for _ in 0..8 {
            let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
            let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
            assert_eq!(u.answer(&answer), Ok(Sent::More));
        }
        let (t, k) = u.transfer().unwrap();
        (t, k.to_vec(), u.client())
    };
    // The second: the same object and source, the transfer and token the first kept.
    let mut hashes = vec![[0u8; 32]; 4];
    let mut u = Upload::resume(client, 7, 0, WINDOW, b"m", &mut hashes, transfer, &token).unwrap();
    let (g, sent) = finish(&mut n, &mut u, &mut src);
    assert_eq!(g, Ok(1));
    // One question, chunk 1 from its start (7 parts), chunks 2 and 3 (4 and 1), the commit. Chunk 0 is not sent.
    assert_eq!(sent, 1 + 7 + 4 + 1 + 1);
    let client = u.client();
    assert!(down(&mut n, client, 7, |_| false).unwrap().2 == src.0);
    // Taken up once more: the node has no such transfer now, and says so. Nothing is aborted or changed.
    let mut hashes = vec![[0u8; 32]; 4];
    let mut u = Upload::resume(client, 7, 0, WINDOW, b"m", &mut hashes, transfer, &token).unwrap();
    assert_eq!(finish(&mut n, &mut u, &mut src), (Err(Error::Refused(hsp_core::code::BAD_TRANSFER, None)), 1));
    assert!(down(&mut n, u.client(), 7, |_| false).unwrap().2 == src.0);
    // A token too long to be one.
    assert!(Upload::resume(client, 7, 0, WINDOW, b"m", &mut hashes, transfer, &[0; 33]).is_none());
}

/// The client is gone after the last chunk and before the commit. The next one finds every chunk at the node: it is
/// told that the commit is next before it asks for it, and a commit without a manifest is not sent.
#[test]
fn an_upload_with_only_the_commit_missing_gets_its_manifest() {
    for chunks in 1..4u16 {
        let mut n = node();
        let mut src = Chunks((0..chunks).map(|i| chunk(20, i as u8 + 1)).collect());
        let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
        let (transfer, token, client) = {
            let mut hashes = vec![[0u8; 32]; chunks as usize];
            let mut u = Upload::new(Client::new(1), 7, 0, WINDOW, b"", &mut hashes);
            while !u.at_commit() {
                let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
                let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
                assert_eq!(u.answer(&answer), Ok(Sent::More));
            }
            assert_eq!(u.next(&mut src, &mut msg, &mut bulk), Err(Error::NoManifest));
            let (t, k) = u.transfer().unwrap();
            (t, k.to_vec(), u.client())
        };
        for passes in [true, false] {
            let mut hashes = vec![[0u8; 32]; chunks as usize];
            let mut u = Upload::resume(client, 7, 0, WINDOW, b"", &mut hashes, transfer, &token).unwrap();
            u.pass_held(&mut src, &mut bulk).unwrap();
            assert!(!u.at_commit(), "the node was not asked yet");
            let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
            let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
            assert_eq!(u.answer(&answer), Ok(Sent::More));
            if passes {
                u.pass_held(&mut src, &mut bulk).unwrap();
                assert!(u.at_commit());
            } else {
                // A caller that forgot it: the commit is not sent, and it can still set the manifest.
                assert_eq!(u.next(&mut src, &mut msg, &mut bulk), Err(Error::NoManifest));
                assert!(u.at_commit());
                u.set_manifest(b"the record");
                assert_eq!(finish(&mut n, &mut u, &mut src), (Ok(1), 1));
                let (_, manifest, back) = down(&mut n, u.client(), 7, |_| false).unwrap();
                assert!(manifest == b"the record" && back == src.0);
            }
        }
    }
}

#[test]
fn a_transfer_with_many_gaps_is_taken_up_in_several_questions() {
    use hsp_wire::Writer;
    let mut n = node();
    let mut src = Chunks((0..60).map(|i| chunk(1, i as u8)).collect());
    // Begin, then every second chunk put by hand: 30 gaps, more than one answer's list is kept for.
    let mut hashes = vec![[0u8; 32]; 60];
    let (transfer, token, client) = {
        let mut u = Upload::new(Client::new(1), 8, 0, WINDOW, b"m", &mut hashes);
        let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
        let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
        let (answer, _) = n.call(&msg[..s.msg], &[]);
        u.answer(&answer).unwrap();
        let (t, k) = u.transfer().unwrap();
        (t, k.to_vec(), u.client())
    };
    let by_hand = Client::new(1);
    for index in (0..60u64).step_by(2) {
        let mut msg = vec![0u8; 512];
        let len = by_hand
            .write(&mut msg, hsp_client::msg::PUT_CHUNK, 1000 + index, &mut |w: &mut Writer<'_>| {
                w.map(3);
                w.uint(0);
                w.uint(transfer);
                w.uint(1);
                w.bytes(&token);
                w.uint(2);
                w.uint(index);
            })
            .unwrap();
        n.call(&msg[..len], &src.0[index as usize]);
    }
    let before = n.calls;
    let mut u = Upload::resume(client, 8, 0, WINDOW, b"m", &mut hashes, transfer, &token).unwrap();
    let (g, sent) = finish(&mut n, &mut u, &mut src);
    assert_eq!(g, Ok(1));
    // The 30 missing chunks, the commit, and two questions (16 gaps are kept from one answer).
    assert_eq!((sent, n.calls - before), (30 + 1 + 2, 33));
    assert!(down(&mut n, u.client(), 8, |_| false).unwrap().2 == src.0);
}

#[test]
fn a_source_that_changed_since_is_refused_at_the_commit() {
    let mut n = node();
    let mut src = Chunks(vec![chunk(3, 1), chunk(3, 2)]);
    let (transfer, token, client) = {
        let mut hashes = vec![[0u8; 32]; 2];
        let mut u = Upload::new(Client::new(1), 9, 0, WINDOW, b"m", &mut hashes);
        let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
        for _ in 0..2 {
            let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
            let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
            u.answer(&answer).unwrap();
        }
        let (t, k) = u.transfer().unwrap();
        (t, k.to_vec(), u.client())
    };
    // Chunk 0 is at the node; the file's first chunk then changes on the client.
    src.0[0] = chunk(3, 99);
    let mut hashes = vec![[0u8; 32]; 2];
    let mut u = Upload::resume(client, 9, 0, WINDOW, b"m", &mut hashes, transfer, &token).unwrap();
    let (r, _) = finish(&mut n, &mut u, &mut src);
    assert!(matches!(r, Err(Error::Refused(..))), "{r:?}");
    // Nothing of it is stored, and the transfer's place is free: the changed file goes up whole.
    assert_eq!(down(&mut n, u.client(), 9, |_| false).err(), Some(Error::Refused(hsp_core::code::NOT_FOUND, None)));
    assert_eq!(up(&mut n, u.client(), 9, 0, &mut src, |_, _| false).0, Ok(1));
}

/// A file sealed as it goes up, one chunk in memory at a time, and taken up again after a restart: what comes
/// back opens, has the manifest's chunk count and root, and is the file.
#[cfg(feature = "seal")]
#[test]
fn a_file_is_sealed_as_it_goes_up() {
    use hsp_client::seal::{seal_manifest, sealed_len, Key, Opening, Place, Plain, Sealing, Wrap, MANIFEST_OVERHEAD};
    struct File<'f>(&'f [u8], usize);
    impl Plain for File<'_> {
        fn len(&self, index: u16) -> usize {
            self.0.chunks(self.1).nth(index as usize).map_or(0, <[u8]>::len)
        }
        fn read(&mut self, index: u16, out: &mut [u8]) {
            out.copy_from_slice(self.0.chunks(self.1).nth(index as usize).unwrap());
        }
    }
    // 5 chunks of at most 300,000 bytes: 74 blocks each sealed, the last shorter.
    const CHUNK: usize = 300_000;
    let file: Vec<u8> = (0..4 * CHUNK + 1234).map(|i| (i as u32).wrapping_mul(2_246_822_519).to_le_bytes()[2]).collect();
    let chunks = file.chunks(CHUNK).count() as u16;
    let (namespace_key, object_key) = (Key::new([11; 32]), Key::new([22; 32]));
    let place = Place { namespace: 1, object: 88, generation: 1 };
    let name = b"name: film.mkv";
    let mut n = node();
    let run = |n: &mut Node, u: &mut Upload<'_>, src: &mut Sealing<'_, File<'_>>, manifest: &mut Vec<u8>, stop_after: usize| -> Option<u64> {
        let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
        for _ in 0..stop_after {
            if u.at_commit() && manifest.is_empty() {
                let content = src.content().expect("every chunk was read");
                manifest.resize(name.len() + MANIFEST_OVERHEAD, 0);
                seal_manifest(&Wrap { namespace_key: &namespace_key, epoch: 1, salt: &[9; 32] }, &object_key, &place, &content, name, manifest).unwrap();
                // Leaked for the test: the upload borrows its manifest for as long as it lives.
                u.set_manifest(Box::leak(manifest.clone().into_boxed_slice()));
            }
            let s = u.next(src, &mut msg, &mut bulk).unwrap();
            let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
            if let Sent::Done { generation } = u.answer(&answer).unwrap() {
                return Some(generation);
            }
        }
        None
    };
    // The first client stops in the middle of chunk 2.
    let mut buf = vec![0u8; sealed_len(CHUNK)];
    let (transfer, token, client) = {
        let mut hashes = vec![[0u8; 32]; chunks as usize];
        let mut src = Sealing::new(File(&file, CHUNK), &object_key, place, chunks, &mut buf);
        let mut u = Upload::new(Client::new(1), 88, 0, WINDOW, b"", &mut hashes);
        assert_eq!(run(&mut n, &mut u, &mut src, &mut vec![], 1 + 5 + 5 + 2), None);
        assert!(src.content().is_err(), "no content before every chunk was read");
        let (t, k) = u.transfer().unwrap();
        (t, k.to_vec(), u.client())
    };
    // The second takes it up: chunks 0 and 1 are sealed again here for their hashes and the tree, not sent.
    let before = n.calls;
    let mut hashes = vec![[0u8; 32]; chunks as usize];
    let mut src = Sealing::new(File(&file, CHUNK), &object_key, place, chunks, &mut buf);
    let mut u = Upload::resume(client, 88, 0, WINDOW, b"", &mut hashes, transfer, &token).unwrap();
    let mut manifest = vec![];
    assert_eq!(run(&mut n, &mut u, &mut src, &mut manifest, usize::MAX), Some(1));
    // One question; chunks 2 and 3 (5 parts each), chunk 4 (1 part); the commit.
    assert_eq!(n.calls - before, 1 + 5 + 5 + 1 + 1);
    // Down and opened.
    let (generation, mut stored, mut sealed) = down(&mut n, u.client(), 88, |_| false).unwrap();
    assert_eq!(generation, 1);
    let (mut opening, m) = Opening::new(&namespace_key, &place, &mut stored).unwrap();
    assert_eq!((opening.chunks(), m), (chunks, &name[..]));
    let mut back: Vec<u8> = vec![];
    for (i, c) in sealed.iter_mut().enumerate() {
        back.extend(opening.chunk(i as u16, c).unwrap());
    }
    assert_eq!(opening.finish(), Ok(()), "whole: the chunk count and the root");
    assert!(back == file, "the file");
    let disk: Vec<u8> = n.fs.dev_mut().blocks.iter().flat_map(|b| b.iter().copied()).collect();
    assert!(!disk.windows(32).any(|w| w == &file[5000..5032]));
}

/// A plaintext source that names a chunk too long: nothing of it is sent, and there is no content to commit.
#[cfg(feature = "seal")]
#[test]
fn a_chunk_that_has_no_place_stops_the_upload() {
    use hsp_client::seal::{Key, Place, Plain, Sealing, CHUNK_MAX};
    struct Long;
    impl Plain for Long {
        fn len(&self, _: u16) -> usize {
            CHUNK_MAX + 1
        }
        fn read(&mut self, _: u16, _: &mut [u8]) {
            panic!("never read");
        }
    }
    let mut n = node();
    let key = Key::new([1; 32]);
    let mut buf = vec![0u8; BLOCK];
    let mut src = Sealing::new(Long, &key, Place { namespace: 1, object: 3, generation: 1 }, 1, &mut buf);
    let mut hashes = [[0u8; 32]; 1];
    let mut u = Upload::new(Client::new(1), 3, 0, WINDOW, b"", &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 512], vec![0u8; WINDOW as usize * BLOCK]);
    let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
    let (answer, _) = n.call(&msg[..s.msg], &[]);
    u.answer(&answer).unwrap();
    assert_eq!(u.next(&mut src, &mut msg, &mut bulk), Err(Error::Size));
    assert!(src.content().is_err());
}

#[test]
fn a_namespace_is_listed_page_by_page_and_an_object_deleted() {
    use hsp_client::{deleted, status, Listing};
    let mut n = node();
    let mut client = Client::new(1);
    // 20 small objects, numbered 3, 6, …, 60.
    for i in 1..=20u32 {
        let (g, c) = up(&mut n, client, i * 3, 0, &mut Chunks(vec![chunk(1, i as u8)]), |_, _| false);
        assert_eq!(g, Ok(1));
        client = c;
    }
    let list = |n: &mut Node, client: Client, from: u32, lose: usize| {
        let mut l = Listing::new(client, from);
        let (mut msg, mut seen, mut pages, mut k) = (vec![0u8; 256], vec![], 0, 0);
        while let Some(len) = l.next(&mut msg).unwrap() {
            let (answer, bulk) = n.call(&msg[..len], &[]);
            assert!(bulk.is_empty(), "a list sends no bulk data");
            k += 1;
            if lose != 0 && k % lose == 0 {
                continue;
            }
            let page = l.answer(&answer).unwrap();
            let last = page.last;
            pages += 1;
            let before = seen.len();
            for e in page {
                assert_eq!((e.generation, e.chunks, e.manifest), (1, 1, &b"a manifest"[..]));
                seen.push(e.object);
            }
            assert!(last || seen.len() > before, "a page that is not the last holds something");
        }
        (seen, pages, l.client())
    };
    let all: Vec<u32> = (1..=20).map(|i| i * 3).collect();
    let (seen, pages, client) = list(&mut n, client, 0, 0);
    // 8 a page at most: 8, 8, 4.
    assert_eq!((seen, pages), (all.clone(), 3));
    // From the middle; and with every second answer lost.
    assert_eq!(list(&mut n, client, 31, 0).0, all[10..].to_vec());
    let (seen, pages, mut client) = list(&mut n, client, 0, 2);
    assert_eq!((seen, pages), (all.clone(), 3));
    // The volume's state, then a delete on the generation seen, and the list without it.
    let mut msg = vec![0u8; 256];
    let (len, request) = client.storage_status(&mut msg).unwrap();
    let before = status(&n.call(&msg[..len], &[]).0, request).unwrap();
    assert_eq!((before.blocks, before.secondary), (8192, 0));
    // In use counts the engine's own blocks and what a reclaim has not freed yet, not only the 20 chunks.
    assert!(before.used > 20 && before.used < before.blocks, "{before:?}");
    // On a generation it has not seen: refused, and the object stays.
    let (len, request) = client.delete_object(&mut msg, 30, 7).unwrap();
    assert!(matches!(deleted(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(..))));
    let (len, request) = client.delete_object(&mut msg, 30, 1).unwrap();
    let root = deleted(&n.call(&msg[..len], &[]).0, request).unwrap();
    assert!(root > before.root_generation);
    // An answer to another request is not this one's.
    let (len, request) = client.storage_status(&mut msg).unwrap();
    let answer = n.call(&msg[..len], &[]).0;
    assert_eq!(status(&answer, request + 1), Err(Error::Answer));
    assert_eq!(status(&answer, request).unwrap().root_generation, root);
    let (seen, _, client) = list(&mut n, client, 0, 0);
    assert_eq!(seen, all.iter().copied().filter(|o| *o != 30).collect::<Vec<_>>());
    // Another namespace sees none of it.
    assert_eq!(list(&mut n, Client::new(2), 0, 0).0, Vec::<u32>::new());
    let _ = client;
}

/// The owner sets the namespace's limit; the client reads what the namespace holds and is told the limit when an
/// upload would pass it, and the refused upload is given up (its chunks' space comes back).
#[test]
fn a_namespace_limit_is_set_read_and_names_itself_in_the_refusal() {
    use hsp_client::{code, quota_set, status};
    let mut n = node();
    let mut client = Client::new(1);
    let mut msg = vec![0u8; 256];
    let read = |n: &mut Node, client: &mut Client| {
        let mut msg = vec![0u8; 256];
        let (len, request) = client.storage_status(&mut msg).unwrap();
        status(&n.call(&msg[..len], &[]).0, request).unwrap()
    };
    let first = read(&mut n, &mut client);
    assert_eq!((first.mine, first.limit), (Some((0, 0)), 0));
    // Not the owner: refused. The owner: in force from the root the answer names.
    let (len, request) = client.set_quota(&mut msg, 40).unwrap();
    assert_eq!(quota_set(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(hsp_core::code::DENIED, None)));
    n.volume = Volume { snapshot: true, owner: true };
    let (len, request) = client.set_quota(&mut msg, 40).unwrap();
    let root = quota_set(&n.call(&msg[..len], &[]).0, request).unwrap();
    assert!(root > first.root_generation);
    n.volume = Volume::default();
    // 16 blocks and the record: 18. Twice fits in 40, a third time does not.
    let (a, c) = up(&mut n, client, 1, 0, &mut Chunks(vec![chunk(16, 1)]), |_, _| false);
    let (b, c) = up(&mut n, c, 2, 0, &mut Chunks(vec![chunk(16, 2)]), |_, _| false);
    assert!(a.is_ok() && b.is_ok(), "{a:?} {b:?}");
    let (third, mut client) = up(&mut n, c, 3, 0, &mut Chunks(vec![chunk(16, 3)]), |_, _| false);
    assert_eq!(third, Err(Error::Refused(code::QUOTA, Some(40))));
    let now = read(&mut n, &mut client);
    assert_eq!((now.mine, now.limit), (Some((36, 0)), 40));
    assert_eq!(n.core.staged(), (0, 0), "the refused upload was given up");
    // A smaller one still fits: the refusal was for the size, not for the namespace.
    let (small, _) = up(&mut n, client, 3, 0, &mut Chunks(vec![chunk(2, 3)]), |_, _| false);
    assert!(small.is_ok(), "{small:?}");
}

#[test]
fn a_page_ends_where_the_answer_does() {
    use hsp_client::Listing;
    let mut n = node();
    let mut client = Client::new(1);
    // Manifests of 900 bytes: one fits a 1,400-byte answer.
    let manifest = vec![0x5au8; 900];
    for object in 1..=3u32 {
        let mut src = Chunks(vec![chunk(1, object as u8)]);
        let mut hashes = vec![[0u8; 32]; 1];
        let mut u = Upload::new(client, object, 0, WINDOW, &manifest, &mut hashes);
        assert_eq!(finish(&mut n, &mut u, &mut src).0, Ok(1));
        client = u.client();
    }
    let mut l = Listing::new(client, 0);
    let (mut msg, mut seen, mut pages) = (vec![0u8; 256], vec![], 0);
    while let Some(len) = l.next(&mut msg).unwrap() {
        let page = n.call(&msg[..len], &[]).0;
        let page = l.answer(&page).unwrap();
        pages += 1;
        seen.extend(page.map(|e| (e.object, e.manifest.len())));
    }
    assert_eq!((seen, pages), (vec![(1, 900), (2, 900), (3, 900)], 3));
}

#[test]
fn snapshots_are_taken_listed_restored_and_deleted() {
    use hsp_client::{code, snapshot_gone, snapshot_made, snapshot_restored, Snapshots};
    const DENIED: u64 = hsp_core::code::DENIED;
    let mut n = node();
    let mut client = Client::new(1);
    let mut msg = vec![0u8; 1024];
    let put = |n: &mut Node, client: Client, object: u32, base: u64, seed: u8| {
        let (g, c) = up(n, client, object, base, &mut Chunks(vec![chunk(1, seed)]), |_, _| false);
        (g.unwrap(), c)
    };
    let read = |n: &mut Node, object: u32| down(n, Client::new(1), object, |_| false).map(|(g, _, chunks)| (g, chunks[0][0]));
    let list = |n: &mut Node, client: Client, lose: usize| {
        let mut l = Snapshots::new(client);
        let (mut msg, mut seen, mut pages, mut k) = (vec![0u8; 256], vec![], 0, 0);
        while let Some(len) = l.next(&mut msg).unwrap() {
            let answer = n.call(&msg[..len], &[]).0;
            k += 1;
            if lose != 0 && k % lose == 0 {
                continue;
            }
            pages += 1;
            seen.extend(l.answer(&answer).unwrap().map(|s| (s.number, s.generation, s.lock_until, s.label.to_vec())));
        }
        (seen, pages, l.client())
    };
    let (g1, c) = put(&mut n, client, 5, 0, 1);
    client = c;
    assert_eq!((g1, read(&mut n, 5)), (1, Ok((1, chunk(1, 1)[0]))));

    // Without the right to: refused, and nothing is taken.
    let (len, request) = client.create_snapshot(&mut msg, 3, 0, b"first").unwrap();
    assert_eq!(snapshot_made(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(DENIED, None)));
    n.volume.snapshot = true;
    // Taken; the same request sent again is answered again; another label on the number is refused.
    let answer = n.call(&msg[..len], &[]).0;
    let held = snapshot_made(&answer, request).unwrap();
    assert_eq!(snapshot_made(&n.call(&msg[..len], &[]).0, request), Ok(held));
    assert_eq!(snapshot_made(&answer, request + 1), Err(Error::Answer));
    let (len, request) = client.create_snapshot(&mut msg, 3, 0, b"another").unwrap();
    assert_eq!(snapshot_made(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(code::EXISTS, None)));
    // The node's own numbers are not a device's to take; a label that is too long is refused.
    let (len, request) = client.create_snapshot(&mut msg, 32, 0, b"mine").unwrap();
    assert_eq!(snapshot_made(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(DENIED, None)));
    let (len, request) = client.create_snapshot(&mut msg, 4, 0, &[0; hsp_client::LABEL_MAX + 1]).unwrap();
    assert!(matches!(snapshot_made(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(..))));

    // The object changes after the snapshot, and a second, locked snapshot holds the new state.
    let (g2, c) = put(&mut n, client, 5, 1, 2);
    client = c;
    assert_eq!((g2, read(&mut n, 5)), (2, Ok((2, chunk(1, 2)[0]))));
    n.core.set_wall_clock(Some(1000));
    let (len, request) = client.create_snapshot(&mut msg, 9, 5000, &[0xab; hsp_client::LABEL_MAX]).unwrap();
    let held2 = snapshot_made(&n.call(&msg[..len], &[]).0, request).unwrap();
    assert!(held2 > held);
    // Listed in the order of their numbers, with every second answer lost too.
    let want = vec![(3, held, 0, b"first".to_vec()), (9, held2, 5000, vec![0xab; hsp_client::LABEL_MAX])];
    let (seen, pages, c) = list(&mut n, client, 0);
    assert_eq!((seen, pages), (want.clone(), 1));
    let (seen, _, c) = list(&mut n, c, 2);
    assert_eq!(seen, want);
    client = c;
    // Three full labels do not fit one 1,400-byte answer: two pages, and nothing is listed twice or left out.
    for number in [10, 11] {
        let (len, request) = client.create_snapshot(&mut msg, number, 0, &[number; hsp_client::LABEL_MAX]).unwrap();
        snapshot_made(&n.call(&msg[..len], &[]).0, request).unwrap();
    }
    for lose in [0, 2] {
        let (seen, pages, _) = list(&mut n, client, lose);
        assert_eq!((seen.iter().map(|s| s.0).collect::<Vec<_>>(), pages), (vec![3, 9, 10, 11], 2));
    }
    for number in [10, 11] {
        let (len, request) = client.delete_snapshot(&mut msg, number).unwrap();
        snapshot_gone(&n.call(&msg[..len], &[]).0, request).unwrap();
    }

    // A locked snapshot stays: before its time, and while the node does not know the time.
    let (len, request) = client.delete_snapshot(&mut msg, 9).unwrap();
    assert_eq!(snapshot_gone(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(code::LOCKED, Some(5000))));
    n.core.set_wall_clock(None);
    assert_eq!(snapshot_gone(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(code::NO_CLOCK, Some(5000))));
    assert_eq!(list(&mut n, client, 0).0, want);

    // Restore is the owner's only. Then the object is what it was at the first snapshot.
    let (len, request) = client.restore_snapshot(&mut msg, 3).unwrap();
    assert_eq!(snapshot_restored(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(DENIED, None)));
    assert_eq!(read(&mut n, 5), Ok((2, chunk(1, 2)[0])));
    n.volume.owner = true;
    let root = snapshot_restored(&n.call(&msg[..len], &[]).0, request).unwrap();
    assert!(root > held2);
    assert_eq!(read(&mut n, 5), Ok((1, chunk(1, 1)[0])));
    // A snapshot that is not there cannot be restored.
    let (len, request) = client.restore_snapshot(&mut msg, 20).unwrap();
    assert!(matches!(snapshot_restored(&n.call(&msg[..len], &[]).0, request), Err(Error::Refused(..))));
    // Both snapshots are still there after the restore, and the second still holds the later state.
    assert_eq!(list(&mut n, client, 0).0, want);
    let (len, request) = client.restore_snapshot(&mut msg, 9).unwrap();
    snapshot_restored(&n.call(&msg[..len], &[]).0, request).unwrap();
    assert_eq!(read(&mut n, 5), Ok((2, chunk(1, 2)[0])));

    // An unlocked one goes; again is the same answer in kind; after its time the locked one goes too.
    let (len, request) = client.delete_snapshot(&mut msg, 3).unwrap();
    let gone = snapshot_gone(&n.call(&msg[..len], &[]).0, request).unwrap();
    assert!(snapshot_gone(&n.call(&msg[..len], &[]).0, request).unwrap() >= gone);
    assert_eq!(list(&mut n, client, 0).0, want[1..].to_vec());
    n.core.set_wall_clock(Some(5000));
    let (len, request) = client.delete_snapshot(&mut msg, 9).unwrap();
    snapshot_gone(&n.call(&msg[..len], &[]).0, request).unwrap();
    let (seen, pages, _) = list(&mut n, client, 0);
    assert_eq!((seen, pages), (vec![], 1));
    assert_eq!(read(&mut n, 5), Ok((2, chunk(1, 2)[0])));
}

#[test]
fn the_node_checks_an_object_on_its_disk_and_names_each_damaged_chunk() {
    use hsp_client::{Checked, Verify};
    let mut n = node();
    // 6 chunks of 1,024 blocks: 24 MiB, more than one command reads.
    // `chunk` with another seed is the same bytes some blocks on, so each chunk is also marked in every second
    // byte: no block of one chunk is a block of another.
    let chunks: Vec<Vec<u8>> = (0..6u8)
        .map(|i| {
            let mut c = chunk(1024, 40 + i);
            c.iter_mut().step_by(2).for_each(|b| *b ^= 0x80 >> i);
            c
        })
        .collect();
    let (g, client) = up(&mut n, Client::new(1), 7, 0, &mut Chunks(chunks.clone()), |_, _| false);
    assert_eq!(g, Ok(1));
    let check = |n: &mut Node, client: Client, object: u32, lose: usize| {
        let mut v = Verify::new(client, object);
        let (mut msg, mut said, mut k) = (vec![0u8; 256], vec![], 0);
        while let Some(len) = v.next(&mut msg).unwrap() {
            let (answer, bulk) = n.call(&msg[..len], &[]);
            assert!(bulk.is_empty(), "a check sends no data");
            k += 1;
            if lose != 0 && k % lose == 0 {
                continue;
            }
            match v.answer(&answer) {
                Ok(c) => said.push(Ok(c)),
                Err(e) => {
                    said.push(Err(e));
                    if !matches!(e, Error::Refused(c, _) if c == hsp_client::code::BUSY || c == hsp_client::code::UNAVAILABLE) {
                        break;
                    }
                }
            }
        }
        assert!(v.answer(&[]).is_err());
        said
    };
    // Whole: two commands (4 chunks are 16 MiB, then the rest).
    let good = vec![Ok(Checked::More { next: 4 }), Ok(Checked::Done { generation: 1 })];
    assert_eq!(check(&mut n, client, 7, 0), good);
    // With every second answer lost, the check still ends and says nothing wrong.
    let lossy = check(&mut n, client, 7, 2);
    assert_eq!(lossy.last(), Some(&Ok(Checked::Done { generation: 1 })));
    assert!(lossy.iter().all(|c| matches!(c, Ok(Checked::More { .. } | Checked::Done { .. }))), "{lossy:?}");
    // One bit changed on the disk in chunks 1 and 5: both are named, and the check goes on between them.
    for which in [1usize, 5] {
        let want = &chunks[which][..BLOCK];
        let found: Vec<usize> = n.fs.dev_mut().blocks.iter().enumerate().filter(|(_, b)| b[..] == *want).map(|(i, _)| i).collect();
        // The pattern comes round every 256 blocks, so the block is there 4 times, all in this chunk.
        assert_eq!(found.len(), 4, "{found:?}");
        let at = found[0];
        n.fs.dev_mut().blocks[at + 3][100] ^= 1;
    }
    let said = check(&mut n, client, 7, 0);
    let damaged: Vec<u16> = said.iter().filter_map(|c| if let Ok(Checked::Damaged(d)) = c { Some(*d) } else { None }).collect();
    assert_eq!((damaged, said.last()), (vec![1, 5], Some(&Ok(Checked::Done { generation: 1 }))), "{said:?}");
    // An object that is not there ends the check with the node's refusal.
    assert!(matches!(check(&mut n, client, 8, 0)[..], [Err(Error::Refused(..))]));
    // A delete does not give the space back at once: the last 8 roots still name the chunks, so on this volume
    // (8,192 blocks, 6,144 of them the object's) the object cannot be put again straight away.
    let mut client = client;
    let mut msg = vec![0u8; 256];
    let (len, request) = client.delete_object(&mut msg, 7, 1).unwrap();
    hsp_client::deleted(&n.call(&msg[..len], &[]).0, request).unwrap();
    let (g, client) = up(&mut n, client, 7, 0, &mut Chunks(chunks.clone()), |_, _| false);
    assert_eq!(g, Err(Error::Refused(hsp_client::code::FULL, None)));
    let _ = (client, good);
}

#[test]
fn a_download_is_taken_up_again_from_the_first_chunk_not_whole() {
    let mut n = node();
    let chunks: Vec<Vec<u8>> = vec![chunk(40, 1), chunk(3, 2), chunk(50, 3), chunk(1, 4)];
    let (g, client) = up(&mut n, Client::new(1), 9, 0, &mut Chunks(chunks.clone()), |_, _| false);
    assert_eq!(g, Ok(1));
    // Run a download; `stop` says after how many answers the client goes away. Returns the whole chunks, the
    // generation, and how it ended.
    let run = |n: &mut Node, mut d: Download, stop: usize| {
        let (mut msg, mut whole, mut part, mut generation, mut k) = (vec![0u8; 256], vec![], vec![], 0, 0);
        loop {
            if k == stop {
                return (whole, generation, Ok(false));
            }
            let Some(s) = d.next(&mut msg).unwrap() else { return (whole, generation, Ok(true)) };
            let (answer, data) = n.call(&msg[..s.msg], &[]);
            k += 1;
            match d.answer(&answer, &data) {
                Ok(Got::Info { generation: g, .. }) => generation = g,
                Ok(Got::Part { index, last, .. }) => {
                    part.extend(&data);
                    if last {
                        whole.push((index, std::mem::take(&mut part)));
                    }
                }
                Err(e) => return (whole, generation, Err(e)),
            }
        }
    };
    // The record, chunk 0 in 3 parts, chunk 1, and one part of chunk 2: then the client goes away.
    let (mut have, generation, end) = run(&mut n, Download::new(client, 9, WINDOW), 6);
    assert_eq!((have.len(), generation, end), (2, 1, Ok(false)));
    // Taken up from chunk 2: only chunks 2 and 3 come, and with what was held the object is whole.
    let calls = n.calls;
    let (rest, generation, end) = run(&mut n, Download::resume(client, 9, WINDOW, 1, 2), usize::MAX);
    assert_eq!((generation, end), (1, Ok(true)));
    // The record, 4 parts of chunk 2, chunk 3.
    assert_eq!(n.calls - calls, 6);
    have.extend(rest);
    assert_eq!(have, chunks.iter().cloned().enumerate().map(|(i, c)| (i as u16, c)).collect::<Vec<_>>());
    // Everything held: only the record is read. More held than there is: refused.
    assert_eq!(run(&mut n, Download::resume(client, 9, WINDOW, 1, 4), usize::MAX), (vec![], 1, Ok(true)));
    assert_eq!(run(&mut n, Download::resume(client, 9, WINDOW, 1, 5), usize::MAX).2, Err(Error::Answer));
    // The object was written meanwhile: what is held is of another version.
    let (g, client) = up(&mut n, client, 9, 1, &mut Chunks(vec![chunk(2, 9)]), |_, _| false);
    assert_eq!(g, Ok(2));
    assert_eq!(run(&mut n, Download::resume(client, 9, WINDOW, 1, 2), usize::MAX), (vec![], 0, Err(Error::Changed)));
}

#[test]
fn a_node_that_serves_an_older_state_is_refused() {
    use hsp_client::{deleted, status, Listing, Newest};
    let mut n = node();
    let mut msg = vec![0u8; 256];
    let root = |n: &mut Node, client: &mut Client| {
        let mut msg = vec![0u8; 256];
        let (len, request) = client.storage_status(&mut msg).unwrap();
        status(&n.call(&msg[..len], &[]).0, request).unwrap().root_generation
    };
    let mut newest = Newest::default();
    let (g, mut client) = up(&mut n, Client::new(1), 1, 0, &mut Chunks(vec![chunk(2, 1)]), |_, _| false);
    assert_eq!(g, Ok(1));
    let first = root(&mut n, &mut client);
    newest.see(first).unwrap();
    // The disk as it is now: what a node could put back later.
    let old = n.fs.dev_mut().blocks.clone();
    // The object is replaced and another deleted: every root the client sees is no lower than the last.
    let (g, c) = up(&mut n, client, 1, 1, &mut Chunks(vec![chunk(2, 2)]), |_, _| false);
    assert_eq!(g, Ok(2));
    client = c;
    let (len, request) = client.delete_object(&mut msg, 1, 2).unwrap();
    let after_delete = deleted(&n.call(&msg[..len], &[]).0, request).unwrap();
    newest.see(after_delete).unwrap();
    let now = root(&mut n, &mut client);
    newest.see(now).unwrap();
    newest.see(now).unwrap();
    assert!(first < after_delete && after_delete <= now);
    // The shell stores it, and a later session starts from it.
    let stored = newest.get();
    assert_eq!(stored, now);
    // The node comes back on the old disk: its answers are well formed and it has the object again.
    let mut back = mounted(Ram { blocks: old });
    let mut client = Client::new(1);
    let answered = root(&mut back, &mut client);
    assert_eq!(answered, first);
    let mut newest = Newest::from(stored);
    assert_eq!(newest.see(answered), Err(Error::Rollback { seen: now, answered: first }));
    // A list page carries the root too, and is refused the same way. Refusing changes nothing of what was seen.
    let mut l = Listing::new(client, 0);
    let len = l.next(&mut msg).unwrap().unwrap();
    let answer = back.call(&msg[..len], &[]).0;
    let page = l.answer(&answer).unwrap();
    assert_eq!(newest.see(page.root_generation), Err(Error::Rollback { seen: now, answered: first }));
    assert_eq!(page.map(|e| (e.object, e.generation)).collect::<Vec<_>>(), vec![(1, 1)]);
    assert_eq!(newest.get(), stored);
    // A client that kept nothing notices nothing: the value has to outlive the session.
    assert_eq!(Newest::default().see(answered), Ok(()));
}

/// The case [`hsp_client::Newest`] does not catch: the node's root generation keeps growing, and it serves an
/// older version of one object. The generation the client's index holds for that object catches it.
#[test]
fn a_node_that_serves_an_older_version_of_one_object_is_refused() {
    use hsp_client::{not_older, status, Listing, Newest};
    let root = |n: &mut Node, client: &mut Client| {
        let mut msg = vec![0u8; 256];
        let (len, request) = client.storage_status(&mut msg).unwrap();
        status(&n.call(&msg[..len], &[]).0, request).unwrap().root_generation
    };
    let mut n = node();
    // Object 1 in its first version, and the disk as it is then.
    let (g, client) = up(&mut n, Client::new(1), 1, 0, &mut Chunks(vec![chunk(2, 1)]), |_, _| false);
    assert_eq!(g, Ok(1));
    let old = n.fs.dev_mut().blocks.clone();
    // The owner replaces it twice. The client's index holds generation 3; it has seen this root.
    let (g, client) = up(&mut n, client, 1, 1, &mut Chunks(vec![chunk(2, 2)]), |_, _| false);
    assert_eq!(g, Ok(2));
    let (g, mut client) = up(&mut n, client, 1, 2, &mut Chunks(vec![chunk(2, 3)]), |_, _| false);
    assert_eq!(g, Ok(3));
    let mut newest = Newest::default();
    newest.see(root(&mut n, &mut client)).unwrap();
    let known = 3;

    // The node goes back to the old disk and makes its root generation grow past what the client saw, with
    // commits that leave object 1 alone. Its answers are well formed.
    let mut lying = mounted(Ram { blocks: old });
    let mut c = Client::new(1);
    let mut o = 100;
    while root(&mut lying, &mut c) <= newest.get() {
        let (g, next) = up(&mut lying, c, o, 0, &mut Chunks(vec![chunk(1, 7)]), |_, _| false);
        assert_eq!(g, Ok(1));
        (c, o) = (next, o + 1);
    }
    assert_eq!(newest.see(root(&mut lying, &mut c)), Ok(()), "the root alone shows nothing");

    // Without the index: the old version comes down as if it were the object. This is the gap.
    let (generation, _, chunks) = down(&mut lying, c, 1, |_| false).unwrap();
    assert!((generation, &chunks[0]) == (1, &chunk(2, 1)));
    // With it: refused at the record, before any chunk is asked for.
    let before = lying.calls;
    let mut d = Download::new(c, 1, WINDOW).at_least(known);
    let mut msg = vec![0u8; 4096];
    let s = d.next(&mut msg).unwrap().unwrap();
    let (answer, data) = lying.call(&msg[..s.msg], &[]);
    assert_eq!(d.answer(&answer, &data).err(), Some(Error::Stale { known: 3, answered: 1 }));
    assert_eq!(d.next(&mut msg).unwrap().map(|s| s.msg), None, "nothing more is asked");
    assert_eq!(lying.calls - before, 1);
    // A list's entries are checked the same way.
    let mut l = Listing::new(c, 0);
    let len = l.next(&mut msg).unwrap().unwrap();
    let answer = lying.call(&msg[..len], &[]).0;
    let listed: Vec<(u32, u64)> = l.answer(&answer).unwrap().map(|e| (e.object, e.generation)).collect();
    assert_eq!(listed[0], (1, 1));
    assert_eq!(not_older(known, listed[0].1), Err(Error::Stale { known: 3, answered: 1 }));

    // The honest node: the same floor passes, and so does a newer version than the index holds.
    let (generation, _, chunks) = {
        let mut d = Download::new(client, 1, WINDOW).at_least(known);
        let (mut generation, mut chunks) = (0, vec![]);
        while let Some(s) = d.next(&mut msg).unwrap() {
            let (answer, data) = n.call(&msg[..s.msg], &[]);
            match d.answer(&answer, &data).unwrap() {
                Got::Info { generation: g, .. } => generation = g,
                Got::Part { .. } => chunks.extend(data),
            }
        }
        (generation, (), chunks)
    };
    assert!((generation, &chunks) == (3, &chunk(2, 3)));
    assert_eq!((not_older(3, 3), not_older(3, 4), not_older(0, 1)), (Ok(()), Ok(()), Ok(())));
}

/// A whole listing against the index in one pass ([`hsp_client::Audit`]): what another device did, and what a
/// node on an old disk shows of itself without one download.
#[test]
fn a_listing_is_checked_against_the_index_in_one_pass() {
    use hsp_client::{Audit, Finding, Listing};
    let audit = |n: &mut Node, client: Client, known: &[(u32, u64)], from: u32| {
        let (mut l, mut a) = (Listing::new(client, from), Audit::new(known, from).unwrap());
        let (mut msg, mut found, mut calls) = (vec![0u8; 256], vec![], 0);
        while let Some(len) = l.next(&mut msg).unwrap() {
            let answer = n.call(&msg[..len], &[]).0;
            calls += 1;
            a.page(l.answer(&answer).unwrap(), &mut |f| found.push(f)).unwrap();
        }
        a.end(&mut |f| found.push(f));
        (found, a.moved(), calls)
    };
    let mut n = node();
    let mut client = Client::new(1);
    // 20 objects, numbered 1 to 20, and the disk as it is then.
    for i in 1..=20u32 {
        let (g, c) = up(&mut n, client, i, 0, &mut Chunks(vec![chunk(1, i as u8)]), |_, _| false);
        assert_eq!(g, Ok(1));
        client = c;
    }
    let old = n.fs.dev_mut().blocks.clone();
    // This device replaces 5 twice and 12 once, and stores 30. Its index is what it then holds.
    for (object, base) in [(5, 1), (5, 2), (12, 1), (30, 0)] {
        let (g, c) = up(&mut n, client, object, base, &mut Chunks(vec![chunk(1, 99)]), |_, _| false);
        assert_eq!(g, Ok(base + 1));
        client = c;
    }
    let mut index: Vec<(u32, u64)> = (1..=20).map(|o| (o, 1)).chain([(30, 1)]).collect();
    (index[4].1, index[11].1) = (3, 2);

    // The honest node, nothing changed since: three pages, nothing to report, one view.
    assert_eq!(audit(&mut n, client, &index, 0), (vec![], false, 3));

    // Another device replaces 7, deletes 9 and stores 40. Each is named once, in order.
    let mut other = Client::new(1);
    let (g, c) = up(&mut n, other, 7, 1, &mut Chunks(vec![chunk(1, 98)]), |_, _| false);
    assert_eq!(g, Ok(2));
    other = c;
    let mut msg = vec![0u8; 256];
    let (len, request) = other.delete_object(&mut msg, 9, 1).unwrap();
    hsp_client::deleted(&n.call(&msg[..len], &[]).0, request).unwrap();
    let (g, _) = up(&mut n, other, 40, 0, &mut Chunks(vec![chunk(1, 97)]), |_, _| false);
    assert_eq!(g, Ok(1));
    let (found, moved, _) = audit(&mut n, client, &index, 0);
    assert_eq!(found, [Finding::Newer { object: 7, known: 1, answered: 2 }, Finding::Gone { object: 9, known: 1 }, Finding::New { object: 40, generation: 1 }]);
    assert!(!moved);
    // From object 8 on, the index below 8 is not asked about.
    assert_eq!(audit(&mut n, client, &index, 8).0, [Finding::Gone { object: 9, known: 1 }, Finding::New { object: 40, generation: 1 }]);

    // The node put back on the old disk: both replaced objects are older than the index holds, and the one
    // stored since is not there. No object was downloaded to find that.
    let mut lying = mounted(Ram { blocks: old });
    let (found, moved, calls) = audit(&mut lying, Client::new(1), &index, 0);
    assert_eq!(found, [Finding::Stale { object: 5, known: 3, answered: 1 }, Finding::Stale { object: 12, known: 2, answered: 1 }, Finding::Gone { object: 30, known: 1 }]);
    assert_eq!((moved, calls), (false, 3));

    // An empty index: every object is new. An index out of order is refused.
    assert_eq!(audit(&mut lying, Client::new(1), &[], 0).0.len(), 20);
    assert!(Audit::new(&[(2, 1), (1, 1)], 0).is_none() && Audit::new(&[(1, 1), (1, 2)], 0).is_none());

    // A namespace that changes between two pages: the audit says its view moved.
    let mut l = Listing::new(client, 0);
    let mut a = Audit::new(&index, 0).unwrap();
    let len = l.next(&mut msg).unwrap().unwrap();
    let first = n.call(&msg[..len], &[]).0;
    a.page(l.answer(&first).unwrap(), &mut |_| ()).unwrap();
    let (g, _) = up(&mut n, Client::new(1), 2, 1, &mut Chunks(vec![chunk(1, 96)]), |_, _| false);
    assert_eq!(g, Ok(2));
    let len = l.next(&mut msg).unwrap().unwrap();
    let second = n.call(&msg[..len], &[]).0;
    a.page(l.answer(&second).unwrap(), &mut |_| ()).unwrap();
    assert!(a.moved(), "object 2 was replaced behind the cursor and the audit did not see it");
}

/// An entry whose object number no object has ends the page, and the page stays ended: asked again it does
/// not go on with the entries behind it.
#[test]
fn an_entry_out_of_range_ends_the_page_for_good() {
    use hsp_client::Listing;
    use hsp_wire::Writer;
    let mut l = Listing::new(Client::new(1), 0);
    let mut msg = vec![0u8; 256];
    l.next(&mut msg).unwrap().unwrap();
    // The answer to request 1: three entries, the second with object number 2^32.
    let mut buf = vec![0u8; 256];
    let mut w = Writer::new(&mut buf);
    w.map(4);
    for (k, v) in [(0, 1), (1, 0x10), (2, 1)] {
        w.uint(k);
        w.uint(v);
    }
    w.uint(5);
    w.map(3);
    w.uint(0);
    w.array(3);
    for object in [1u64, 1 << 32, 3] {
        w.array(4);
        w.uint(object);
        w.uint(1);
        w.uint(1);
        w.bytes(b"m");
    }
    w.uint(1);
    w.null();
    w.uint(2);
    w.uint(7);
    let answer = w.finish().unwrap().to_vec();
    let mut page = l.answer(&answer).unwrap();
    assert_eq!(page.next().map(|e| e.object), Some(1));
    assert_eq!(page.next().map(|e| e.object), None);
    assert_eq!(page.next().map(|e| e.object), None, "the page went on behind the entry that ended it");
}

/// The checks above with nothing carried over in the test's own variables: one session fills an index and
/// writes it out, and the next one has the file's bytes and nothing else. A node put back on an old disk is
/// then refused at the first answer, and one that made its root grow at the object and in the listing.
#[test]
fn an_index_kept_in_a_file_catches_the_old_disk_in_the_next_session() {
    use hsp_client::index::{self, Index};
    use hsp_client::{deleted, status, Audit, Finding, Listing};
    const ID: [u8; 32] = [7; 32];
    let root = |n: &mut Node, client: &mut Client| {
        let mut msg = vec![0u8; 256];
        let (len, request) = client.storage_status(&mut msg).unwrap();
        status(&n.call(&msg[..len], &[]).0, request).unwrap().root_generation
    };
    let mut n = node();

    // Session 1. Objects 1 to 6 stored, and the disk as it is then.
    let file = {
        let mut room = [(0, 0); 16];
        let mut index = Index::new(ID, 1, &mut room);
        let mut client = Client::new(1);
        for o in 1..=6u32 {
            let (g, c) = up(&mut n, client, o, index.floor(o), &mut Chunks(vec![chunk(1, o as u8)]), |_, _| false);
            index.hold(o, g.unwrap()).unwrap();
            client = c;
        }
        index.see(root(&mut n, &mut client)).unwrap();
        // Object 2 replaced twice, 4 deleted, 9 stored: the index follows each.
        for o in [2, 2, 9] {
            let (g, c) = up(&mut n, client, o, index.floor(o), &mut Chunks(vec![chunk(1, 50 + o as u8)]), |_, _| false);
            index.hold(o, g.unwrap()).unwrap();
            client = c;
        }
        let mut msg = vec![0u8; 256];
        let (len, request) = client.delete_object(&mut msg, 4, index.floor(4)).unwrap();
        index.see(deleted(&n.call(&msg[..len], &[]).0, request).unwrap()).unwrap();
        assert_eq!(index.forget(4), Some(1));
        index.see(root(&mut n, &mut client)).unwrap();
        let mut file = vec![0u8; index::stored_len(index.len())];
        index.store(&mut file).unwrap();
        file
    };
    let old = {
        // What the disk was before the replacements: made again, since the first session kept no copy.
        let mut early = node();
        let mut client = Client::new(1);
        for o in 1..=6u32 {
            let (g, c) = up(&mut early, client, o, 0, &mut Chunks(vec![chunk(1, o as u8)]), |_, _| false);
            assert_eq!(g, Ok(1));
            client = c;
        }
        early.fs.dev_mut().blocks.clone()
    };

    // Session 2 has the file. The honest node: the root passes, the listing shows nothing.
    let mut room = [(0, 0); 16];
    let mut index = Index::open(&file, ID, 1, &mut room).unwrap();
    assert_eq!(index.known(), [(1, 1), (2, 3), (3, 1), (5, 1), (6, 1), (9, 1)]);
    let audit = |n: &mut Node, known: &[(u32, u64)]| {
        let (mut l, mut a) = (Listing::new(Client::new(1), 0), Audit::new(known, 0).unwrap());
        let (mut msg, mut found, mut roots) = (vec![0u8; 256], vec![], vec![]);
        while let Some(len) = l.next(&mut msg).unwrap() {
            let answer = n.call(&msg[..len], &[]).0;
            let page = l.answer(&answer).unwrap();
            roots.push(page.root_generation);
            a.page(page, &mut |f| found.push(f)).unwrap();
        }
        a.end(&mut |f| found.push(f));
        (found, roots)
    };
    let (found, roots) = audit(&mut n, index.known());
    assert!(found.is_empty() && roots.iter().all(|r| index.see(*r).is_ok()));

    // The node on the old disk: its first answer is from a lower root than the file holds.
    let mut back = mounted(Ram { blocks: old });
    let answered = root(&mut back, &mut Client::new(1));
    assert_eq!(index.see(answered), Err(index::Error::Rollback { seen: index.newest(), answered }));
    // It makes its root grow past that with commits elsewhere. The root passes; the objects do not.
    let (mut c, mut o) = (Client::new(1), 100);
    while root(&mut back, &mut c) <= index.newest() {
        let (g, next) = up(&mut back, c, o, 0, &mut Chunks(vec![chunk(1, 7)]), |_, _| false);
        assert_eq!(g, Ok(1));
        (c, o) = (next, o + 1);
    }
    assert_eq!(index.see(root(&mut back, &mut c)), Ok(()));
    let mut d = Download::new(c, 2, WINDOW).at_least(index.floor(2));
    let mut msg = vec![0u8; 4096];
    let s = d.next(&mut msg).unwrap().unwrap();
    let (answer, data) = back.call(&msg[..s.msg], &[]);
    assert_eq!(d.answer(&answer, &data).err(), Some(Error::Stale { known: 3, answered: 1 }));
    let (found, _) = audit(&mut back, index.known());
    assert_eq!(found[..3], [Finding::Stale { object: 2, known: 3, answered: 1 }, Finding::New { object: 4, generation: 1 }, Finding::Gone { object: 9, known: 1 }]);
    assert!(found[3..].iter().all(|f| matches!(f, Finding::New { object: 100.., .. })));

    // A session with no file: the same node is taken at its word. That is the first contact, and stays open.
    let mut empty = [(0, 0); 16];
    let mut first = Index::new(ID, 1, &mut empty);
    assert_eq!(first.see(answered), Ok(()));
    assert_eq!(Download::new(Client::new(1), 2, WINDOW).at_least(first.floor(2)).next(&mut msg).unwrap().map(|s| s.msg > 0), Some(true));
}

/// A listing taken into the index in one pass ([`hsp_client::index::Refresh`]): it names what
/// [`hsp_client::Audit`] names, takes another device's work in, and keeps every floor a node on an old disk
/// would have it drop.
#[test]
fn a_listing_is_taken_into_the_index_and_the_floors_stay() {
    use hsp_client::index::{self, Index, Refresh};
    use hsp_client::{Audit, Finding, Listing};
    const ID: [u8; 32] = [7; 32];
    // The listing from `from` on, through a refresh and through an audit of the index as it was before.
    let refresh = |n: &mut Node, index: &mut Index<'_>, from: u32| {
        let before = index.known().to_vec();
        // The audit first, in a listing of its own: the node does not change between the two.
        let (mut l, mut a) = (Listing::new(Client::new(1), from), Audit::new(&before, from).unwrap());
        let (mut msg, mut found, mut audited) = (vec![0u8; 256], vec![], vec![]);
        while let Some(len) = l.next(&mut msg).unwrap() {
            let answer = n.call(&msg[..len], &[]).0;
            a.page(l.answer(&answer).unwrap(), &mut |f| audited.push(f)).unwrap();
        }
        a.end(&mut |f| audited.push(f));
        let (mut l, mut r) = (Listing::new(Client::new(1), from), Refresh::new(from));
        while let Some(len) = l.next(&mut msg).unwrap() {
            let answer = n.call(&msg[..len], &[]).0;
            let result = r.page(index, l.answer(&answer).unwrap(), &mut |f| found.push(f));
            if result.is_err() {
                return (found, result, r.moved());
            }
        }
        r.end(index, &mut |f| found.push(f));
        assert_eq!(found, audited, "the refresh and the audit name the same");
        (found, Ok(()), r.moved())
    };
    let mut n = node();
    let mut client = Client::new(1);
    let mut room = [(0, 0); 32];
    let mut index = Index::new(ID, 1, &mut room);
    for o in 1..=20u32 {
        let (g, c) = up(&mut n, client, o, 0, &mut Chunks(vec![chunk(1, o as u8)]), |_, _| false);
        index.hold(o, g.unwrap()).unwrap();
        client = c;
    }
    let old = n.fs.dev_mut().blocks.clone();
    for (o, base) in [(5, 1), (5, 2), (12, 1), (30, 0)] {
        let (g, c) = up(&mut n, client, o, base, &mut Chunks(vec![chunk(1, 99)]), |_, _| false);
        index.hold(o, g.unwrap()).unwrap();
        client = c;
    }
    // Nothing changed since: nothing found, and the newest root is now the listing's.
    assert_eq!(refresh(&mut n, &mut index, 0), (vec![], Ok(()), false));
    let seen = index.newest();
    assert!(seen > 0);

    // Another device replaces 7, deletes 9 and stores 40. 7 and 40 are taken; 9 is named and kept.
    let (g, other) = up(&mut n, Client::new(1), 7, 1, &mut Chunks(vec![chunk(1, 98)]), |_, _| false);
    assert_eq!(g, Ok(2));
    let mut msg = vec![0u8; 256];
    let mut other = other;
    let (len, request) = other.delete_object(&mut msg, 9, 1).unwrap();
    hsp_client::deleted(&n.call(&msg[..len], &[]).0, request).unwrap();
    let (g, _) = up(&mut n, other, 40, 0, &mut Chunks(vec![chunk(1, 97)]), |_, _| false);
    assert_eq!(g, Ok(1));
    let (found, result, _) = refresh(&mut n, &mut index, 0);
    assert_eq!(found, [Finding::Newer { object: 7, known: 1, answered: 2 }, Finding::Gone { object: 9, known: 1 }, Finding::New { object: 40, generation: 1 }]);
    assert_eq!(result, Ok(()));
    assert_eq!((index.floor(7), index.floor(9), index.floor(40), index.len()), (2, 1, 1, 22));
    assert!(index.newest() > seen);
    // A second pass finds only what still waits for the owner. The owner says 9 is gone.
    assert_eq!(refresh(&mut n, &mut index, 0).0, [Finding::Gone { object: 9, known: 1 }]);
    index.accept(Finding::Gone { object: 9, known: 1 }).unwrap();
    assert_eq!(refresh(&mut n, &mut index, 0).0, []);
    // From object 8 on, the index below 8 is not asked about.
    assert_eq!(refresh(&mut n, &mut index, 8).0, []);
    let held = index.known().to_vec();

    // The node on the old disk: the first page is from a lower root, and nothing of it is taken.
    let mut back = mounted(Ram { blocks: old });
    let (found, result, _) = refresh(&mut back, &mut index, 0);
    assert!(found.is_empty() && matches!(result, Err(index::Error::Rollback { .. })));
    assert_eq!(index.known(), held);
    // It makes its root grow. Now the pages pass the root, the stale objects are named, and every floor
    // stays: the index holds no generation lower than before.
    let status_root = |n: &mut Node| {
        let (mut c, mut msg) = (Client::new(1), vec![0u8; 256]);
        let (len, request) = c.storage_status(&mut msg).unwrap();
        hsp_client::status(&n.call(&msg[..len], &[]).0, request).unwrap().root_generation
    };
    let (mut c, mut o) = (Client::new(1), 100);
    while status_root(&mut back) <= index.newest() {
        let (g, next) = up(&mut back, c, o, 0, &mut Chunks(vec![chunk(1, 7)]), |_, _| false);
        assert_eq!(g, Ok(1));
        (c, o) = (next, o + 1);
    }
    let (found, result, _) = refresh(&mut back, &mut index, 0);
    assert_eq!(result, Ok(()));
    let stale: Vec<_> = found.iter().filter(|f| !matches!(f, Finding::New { .. })).copied().collect();
    assert_eq!(stale, [Finding::Stale { object: 5, known: 3, answered: 1 }, Finding::Stale { object: 7, known: 2, answered: 1 }, Finding::Stale { object: 12, known: 2, answered: 1 }, Finding::Gone { object: 30, known: 1 }, Finding::Gone { object: 40, known: 1 }]);
    assert!(held.iter().all(|(o, g)| index.floor(*o) == *g), "a floor was lowered");
    // What it listed that the index did not hold was taken as new: 9 (the owner had let it go) and its own.
    assert_eq!(index.floor(9), 1);

    // No room for a new object: named, and what was held is still held.
    let mut small = [(0, 0); 3];
    let mut few = Index::new(ID, 1, &mut small);
    let (found, result, _) = refresh(&mut n, &mut few, 0);
    assert_eq!((found.len(), result), (3, Err(index::Error::Room { needed: 4 })));
    assert_eq!(few.known(), [(1, 1), (2, 1), (3, 1)]);
}


#[test]
fn a_commit_says_the_root_it_was_made_in() {
    let mut n = node();
    let status_root = |n: &mut Node| {
        let (mut c, mut msg) = (Client::new(1), vec![0u8; 256]);
        let (len, request) = c.storage_status(&mut msg).unwrap();
        hsp_client::status(&n.call(&msg[..len], &[]).0, request).unwrap().root_generation
    };
    let mut roots = vec![];
    for (object, base) in [(5u32, 0u64), (5, 1), (6, 0)] {
        let before = status_root(&mut n);
        let mut src = Chunks(vec![chunk(2, object as u8 + base as u8)]);
        let mut hashes = vec![[0u8; 32]; 1];
        let mut u = Upload::new(Client::new(1), object, base, WINDOW, b"a manifest", &mut hashes);
        let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; WINDOW as usize * BLOCK]);
        loop {
            assert_eq!(u.root(), None, "no root before the commit");
            let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
            let (answer, _) = n.call(&msg[..s.msg], &bulk[..s.bulk]);
            if let Sent::Done { .. } = u.answer(&answer).unwrap() {
                break;
            }
        }
        // The root the node is in now, and a newer one than before the upload.
        let root = u.root().unwrap();
        assert_eq!(root, status_root(&mut n));
        assert!(root > before);
        roots.push(root);
    }
    assert!(roots[0] < roots[1] && roots[1] < roots[2]);
}
