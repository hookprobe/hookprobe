// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The client against the node's own command core on the storage engine: an object up and down in 16-block
//! parts, answers lost on the way, damage on the way, a refused commit.
use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_client::{Client, Download, Error, Got, Sent, Source, Upload};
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
        Volume::default()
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
}

fn node() -> Node {
    let blocks = 8192;
    let mut d = Ram::new(blocks);
    Fs::format(&mut d).unwrap();
    let bitmap = Box::leak(vec![0u64; hpsf::Space::words(blocks as u64)].into_boxed_slice());
    let block = Box::leak(Box::new([0u8; BLOCK]));
    let mut fs = Fs::mount(d, bitmap, block).unwrap();
    fs.forget_transfers().unwrap();
    let hashes = Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice());
    Node { fs, core: Core::new([7; 32], hashes), out: vec![0; 1400], data_out: vec![0; WINDOW as usize * BLOCK], calls: 0 }
}

impl Node {
    fn call(&mut self, msg: &[u8], data: &[u8]) -> (Vec<u8>, Vec<u8>) {
        assert!(data.len() <= WINDOW as usize * BLOCK, "more bulk data than the service takes");
        self.calls += 1;
        let r = self.core.handle(&mut self.fs, &Me, 0, msg, data, &mut self.out, &mut self.data_out).expect("a direct engine never waits");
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
    assert_eq!([m::LIST_OBJECTS, m::BEGIN_PUT, m::PUT_CHUNK, m::COMMIT_OBJECT, m::RESUME_TRANSFER, m::ABORT_TRANSFER, m::GET_OBJECT, m::DELETE_OBJECT, m::VERIFY_OBJECT, m::GET_STORAGE_STATUS], [msg::LIST_OBJECTS, msg::BEGIN_PUT, msg::PUT_CHUNK, msg::COMMIT_OBJECT, msg::RESUME_TRANSFER, msg::ABORT_TRANSFER, msg::GET_OBJECT, msg::DELETE_OBJECT, msg::VERIFY_OBJECT, msg::GET_STORAGE_STATUS]);
    assert_eq!([c::FULL, c::UNAVAILABLE, c::BUSY, c::OUT_OF_ORDER], [code::FULL, code::UNAVAILABLE, code::BUSY, code::OUT_OF_ORDER]);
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
