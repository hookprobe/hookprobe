// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Damaged copies of every command into the HSP core on a real volume (`testkit/mutate.rs`).
//!
//! The sender is a paired device with a session of its own: it may read, write and delete in namespaces 1 to
//! 8 and take snapshots, and it is not the owner. Whatever it sends:
//! - **the node answers**, with one message of the strict profile that fits its buffer, and never panics;
//! - **a namespace it has no rights in does not change**: another device's object in namespace 9 is read back
//!   at the same generation with the same bytes, and nothing is added beside it;
//! - **the volume stays whole**: at the end a scrub finds nothing lost and no block in use that the map held
//!   free, and an honest upload is taken (or refused only because the volume is full).
//!
//! Not a coverage-guided fuzzer: see the mutator's own note.
#[path = "../../testkit/mutate.rs"]
mod mutate;

use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_core::{code, msg, Authority, Core, Rights, Volume};
use hsp_wire::{validate, Item, Limits, Reader, Writer};

const DISK: usize = 8192;
const NOW: u64 = 10;

struct Who {
    device: u64,
    /// The highest namespace it has rights in.
    upto: u8,
}

impl Authority for Who {
    fn device(&self) -> u64 {
        self.device
    }
    fn rights(&self, namespace: u8, _: Option<&[u8]>) -> Rights {
        let ok = namespace <= self.upto;
        Rights { read: ok, write: ok, delete: ok, status: ok }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        Volume { snapshot: true, owner: false }
    }
}

enum V {
    U(u64),
    B(Vec<u8>),
    Hashes(Vec<[u8; 32]>),
}

fn req(kind: u64, request: u64, ns: u64, fields: &[(u64, V)]) -> Vec<u8> {
    let mut buf = vec![0u8; 4096];
    let mut w = Writer::new(&mut buf);
    w.map(5);
    for (k, v) in [(0, 1), (1, kind), (2, request), (3, ns)] {
        w.uint(k);
        w.uint(v);
    }
    w.uint(5);
    w.map(fields.len() as u64);
    for (k, v) in fields {
        w.uint(*k);
        match v {
            V::U(x) => w.uint(*x),
            V::B(b) => w.bytes(b),
            V::Hashes(hs) => {
                w.array(hs.len() as u64);
                for h in hs {
                    w.bytes(h);
                }
            }
        }
    }
    w.finish().unwrap().to_vec()
}

fn chunk(blocks: usize, seed: u8) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn sha(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

/// An answer: its error code (0: none), and the unsigned and byte-string fields of its payload.
#[derive(Default, Debug)]
struct Ans {
    error: u64,
    uints: Vec<(u64, u64)>,
    bytes: Vec<(u64, Vec<u8>)>,
}

impl Ans {
    fn u(&self, k: u64) -> u64 {
        self.uints.iter().find(|f| f.0 == k).unwrap_or_else(|| panic!("no number {k} in {self:?}")).1
    }
    fn b(&self, k: u64) -> Vec<u8> {
        self.bytes.iter().find(|f| f.0 == k).unwrap_or_else(|| panic!("no bytes {k} in {self:?}")).1.clone()
    }
}

fn parse(out: &[u8]) -> Ans {
    assert_eq!(validate(out, &Limits::CONTROL), Ok(()), "an answer outside the strict profile: {out:02x?}");
    let mut r = Reader::new(out, &Limits::CONTROL).unwrap();
    let Some(Item::Map(n)) = r.next_item() else { panic!("an answer that is not a map") };
    let mut a = Ans::default();
    for _ in 0..n {
        let Some(Item::Uint(k)) = r.next_item() else { panic!("an answer with a key that is not a number") };
        let Some(Item::Map(m)) = (if k == 5 || k == 7 { r.next_item() } else { None }) else {
            r.skip().unwrap();
            continue;
        };
        for _ in 0..m {
            let Some(Item::Uint(f)) = r.next_item() else { panic!() };
            let at = r.position();
            match r.next_item() {
                Some(Item::Uint(v)) if k == 7 && f == 0 => a.error = v,
                Some(Item::Uint(v)) if k == 5 => a.uints.push((f, v)),
                Some(Item::Bytes(b)) if k == 5 => a.bytes.push((f, b.to_vec())),
                Some(Item::Array(_) | Item::Map(_)) => {
                    // Skip the whole value: read it again from its start.
                    let mut again = Reader::new(out, &Limits::CONTROL).unwrap();
                    while again.position() < at {
                        again.next_item();
                    }
                    again.skip().unwrap();
                    while r.position() < again.position() {
                        r.next_item();
                    }
                }
                _ => {}
            }
        }
    }
    a
}

struct Node {
    fs: Fs<'static, Ram>,
    core: Core<'static>,
}

impl Node {
    fn new() -> Node {
        let mut d = Ram::new(DISK);
        Fs::format(&mut d).unwrap();
        let bitmap = Box::leak(vec![0u64; hpsf::Space::words(DISK as u64)].into_boxed_slice());
        let node = Box::leak(Box::new([0u8; BLOCK]));
        let mut fs = Fs::mount(d, bitmap, node).unwrap();
        fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
        fs.forget_transfers().unwrap();
        Node { fs, core: Core::new([7; 32], Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice())) }
    }

    /// One command: the answer and the bulk data. Every answer is checked to be one whole message in bounds.
    fn call(&mut self, who: &Who, msg: &[u8], data: &[u8]) -> (Ans, Vec<u8>) {
        let (mut out, mut data_out) = (vec![0u8; 1400], vec![0u8; 4 << 20]);
        self.core.set_wall_clock(Some(NOW));
        let r = self.core.handle(&mut self.fs, who, NOW, msg, data, &mut out, &mut data_out).expect("a direct engine never waits");
        assert!(r.len > 0 && r.len <= out.len() && r.data <= data_out.len(), "an answer of {} bytes with {} of data", r.len, r.data);
        (parse(&out[..r.len]), data_out[..r.data].to_vec())
    }

    fn upload(&mut self, who: &Who, ns: u64, id: u64, base: u64, chunks: &[Vec<u8>], manifest: &[u8]) -> Ans {
        let (a, _) = self.call(who, &req(msg::BEGIN_PUT, 1, ns, &[(0, V::U(id)), (1, V::U(chunks.len() as u64)), (2, V::U(base))]), &[]);
        if a.error != 0 {
            return a;
        }
        let (t, token) = (a.u(0), a.b(1));
        for (i, c) in chunks.iter().enumerate() {
            let (p, _) = self.call(who, &req(msg::PUT_CHUNK, 2, ns, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(i as u64))]), c);
            if p.error != 0 {
                let _ = self.call(who, &req(msg::ABORT_TRANSFER, 3, ns, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
                return p;
            }
        }
        let hashes = chunks.iter().map(|c| sha(c)).collect();
        self.call(who, &req(msg::COMMIT_OBJECT, 4, ns, &[(0, V::U(t)), (1, V::B(token)), (2, V::Hashes(hashes)), (3, V::B(manifest.to_vec())), (4, V::U(id)), (5, V::U(base))]), &[]).0
    }
}

#[test]
fn a_device_cannot_stop_the_node_or_change_a_namespace_it_has_no_rights_in() {
    let (owner, device) = (Who { device: 1, upto: 255 }, Who { device: 2, upto: 8 });
    let mut n = Node::new();
    // Another device's object, where the sender has no rights.
    let kept = [chunk(2, 90), chunk(1, 91)];
    let c = n.upload(&owner, 9, 500, 0, &kept, b"not yours");
    assert_eq!((c.error, c.u(1)), (0, 1), "{c:?}");
    // What the sender owns, so that its commands reach past the first check: an object, a snapshot, and a
    // transfer under way with a valid token.
    let data = [vec![], chunk(1, 1), chunk(3, 2), vec![0x55; 100], chunk(1, 3)];
    assert_eq!(n.upload(&device, 1, 42, 0, &[data[1].clone(), data[2].clone()], b"mine").error, 0);
    assert_eq!(n.call(&device, &req(msg::CREATE_SNAPSHOT, 5, 1, &[(0, V::U(3)), (1, V::U(0)), (2, V::B(b"x".to_vec()))]), &[]).0.error, 0);
    let (b, _) = n.call(&device, &req(msg::BEGIN_PUT, 6, 1, &[(0, V::U(77)), (1, V::U(3)), (2, V::U(0))]), &[]);
    assert_eq!(b.error, 0, "{b:?}");
    let (t, token) = (b.u(0), b.b(1));
    let tok = || V::B(token.clone());
    let hashes = || V::Hashes(vec![sha(&data[1]), sha(&data[2]), sha(&data[4])]);
    let corpus = vec![
        req(msg::LIST_OBJECTS, 10, 1, &[(1, V::U(3))]),
        req(msg::LIST_OBJECTS, 11, 1, &[(0, V::U(42))]),
        req(msg::BEGIN_PUT, 12, 1, &[(0, V::U(78)), (1, V::U(2)), (2, V::U(0))]),
        req(msg::BEGIN_PUT, 13, 2, &[(0, V::U(42)), (1, V::U(1)), (2, V::U(1))]),
        req(msg::PUT_CHUNK, 14, 1, &[(0, V::U(t)), (1, tok()), (2, V::U(0))]),
        req(msg::PUT_CHUNK, 15, 1, &[(0, V::U(t)), (1, tok()), (2, V::U(1))]),
        req(msg::PUT_CHUNK, 16, 1, &[(0, V::U(t)), (1, tok()), (2, V::U(2))]),
        req(msg::COMMIT_OBJECT, 17, 1, &[(0, V::U(t)), (1, tok()), (2, hashes()), (3, V::B(b"m".to_vec())), (4, V::U(77)), (5, V::U(0))]),
        req(msg::RESUME_TRANSFER, 18, 1, &[(0, V::U(t)), (1, tok())]),
        req(msg::ABORT_TRANSFER, 19, 1, &[(0, V::U(t)), (1, tok())]),
        req(msg::GET_OBJECT, 20, 1, &[(0, V::U(42))]),
        req(msg::GET_OBJECT, 21, 1, &[(0, V::U(42)), (1, V::U(1))]),
        req(msg::GET_OBJECT, 22, 9, &[(0, V::U(500)), (1, V::U(0))]),
        req(msg::DELETE_OBJECT, 23, 1, &[(0, V::U(42)), (1, V::U(1))]),
        req(msg::DELETE_OBJECT, 24, 9, &[(0, V::U(500)), (1, V::U(1))]),
        req(msg::VERIFY_OBJECT, 25, 1, &[(0, V::U(42))]),
        req(msg::GET_STORAGE_STATUS, 26, 1, &[]),
        req(msg::SET_QUOTA, 27, 1, &[(0, V::U(100))]),
        req(msg::SET_SCHEDULE, 28, 1, &[(0, V::U(86_400)), (1, V::U(30)), (2, V::U(2_592_000))]),
        req(msg::REMOVE_DEVICE, 29, 1, &[(0, V::U(1))]),
        req(msg::CREATE_SNAPSHOT, 30, 1, &[(0, V::U(4)), (1, V::U(1000)), (2, V::B(b"daily".to_vec()))]),
        req(msg::RESTORE_SNAPSHOT, 31, 1, &[(0, V::U(3))]),
        req(msg::LIST_SNAPSHOTS, 32, 1, &[]),
        req(msg::DELETE_SNAPSHOT, 33, 1, &[(0, V::U(3))]),
    ];
    for m in &corpus {
        assert_eq!(validate(m, &Limits::CONTROL), Ok(()));
    }
    let check = |n: &mut Node| {
        let (g, _) = n.call(&owner, &req(msg::GET_OBJECT, 90, 9, &[(0, V::U(500))]), &[]);
        assert_eq!((g.error, g.u(0), g.u(1), g.b(2)), (0, 1, 2, b"not yours".to_vec()), "the other device's object changed: {g:?}");
        for (i, c) in kept.iter().enumerate() {
            let (a, d) = n.call(&owner, &req(msg::GET_OBJECT, 91, 9, &[(0, V::U(500)), (1, V::U(i as u64))]), &[]);
            assert!(a.error == 0 && d == *c, "chunk {i} of the other device's object changed");
        }
        for other in [499u64, 501, 42, 77, 78] {
            let (a, _) = n.call(&owner, &req(msg::GET_OBJECT, 92, 9, &[(0, V::U(other))]), &[]);
            assert_eq!(a.error, code::NOT_FOUND, "object {other} appeared in the namespace");
        }
    };
    let mut rng = mutate::Rng::new(79);
    let mut round = 0usize;
    let (accepted, refused) = mutate::run(0x4853_5043, &corpus, |d| {
        round += 1;
        let (a, _) = n.call(&device, d, &data[rng.below(data.len())]);
        if round % 2000 == 0 {
            n.core.tick(&mut n.fs, NOW).unwrap();
            check(&mut n);
        }
        a.error == 0
    });
    assert!(accepted > 0 && refused > 0, "{accepted} accepted, {refused} refused");
    check(&mut n);
    // The node still serves, and the volume is whole.
    let u = n.upload(&owner, 9, 600, 0, &[chunk(1, 60)], b"after");
    assert!(u.error == 0 || u.error == code::FULL, "an honest upload after it all: {u:?}");
    let mut seen = vec![0u64; hpsf::Space::words(DISK as u64)];
    let s = n.fs.scrub(&mut seen).unwrap();
    assert_eq!((s.lost, s.map_missing, s.map_damaged), (0, 0, 0), "{s:?}");
    println!("hsp-core: {accepted} commands done, {refused} refused; scrub checked {} blocks", s.checked);
}
