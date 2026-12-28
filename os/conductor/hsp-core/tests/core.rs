// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The HSP core on the storage engine: the data commands, a duplicate transaction, a concurrent modification, a
//! resumed transfer, rights, the idle time-out, malformed input; and the same scripts through the event loop.
use hpsf::sansio::{CacheDev, Entry, Request, Slot};
use hpsf::sim::Ram;
use hpsf::{BlockDev, Fs, BLOCK};
use hsp_core::{code, msg, Authority, Core, Reply, Rights, Schedule, Volume, Wait, SCHEDULED};
use hsp_wire::{Item, Limits, Reader, Writer};

const DISK: usize = 8192;

struct Who {
    device: u64,
    rights: Rights,
    volume: Volume,
}

impl Authority for Who {
    fn device(&self) -> u64 {
        self.device
    }
    fn rights(&self, _namespace: u8, _capability: Option<&[u8]>) -> Rights {
        self.rights
    }
    fn volume(&self, _capability: Option<&[u8]>) -> Volume {
        self.volume
    }
    fn remove_device(&self, device: u64) -> hsp_core::Removal {
        PAIRED.with(|p| match p.borrow_mut().as_mut() {
            None => hsp_core::Removal::Unsupported,
            Some((paired, asked)) => {
                *asked += 1;
                match paired.iter().position(|d| *d == device) {
                    Some(i) => {
                        paired.remove(i);
                        hsp_core::Removal::Removed
                    }
                    None => hsp_core::Removal::Unknown,
                }
            }
        })
    }
}

thread_local! {
    /// The session layer's devices in this test, and how often it was asked to remove one. `None`: a session
    /// layer that does not take the request.
    static PAIRED: std::cell::RefCell<Option<(Vec<u64>, u32)>> = const { std::cell::RefCell::new(None) };
}

const ALL: Rights = Rights { read: true, write: true, delete: true, status: true };

fn dev(device: u64) -> Who {
    Who { device, rights: ALL, volume: Volume { snapshot: true, owner: false } }
}

/// A value of a request's payload.
#[derive(Clone)]
enum V {
    U(u64),
    B(Vec<u8>),
    Hashes(Vec<[u8; 32]>),
}

/// A request: `{0: 1, 1: kind, 2: request, 3: ns, 5: {fields}}`.
fn req(kind: u64, request: u64, ns: u64, fields: &[(u64, V)]) -> Vec<u8> {
    let mut buf = vec![0u8; 70_000];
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

/// An answer, flattened: the error code (0 for none) and the payload's top-level scalar values by key.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Ans {
    error: u64,
    detail: Option<u64>,
    fields: Vec<(u64, String)>,
}

impl Ans {
    fn u(&self, k: u64) -> u64 {
        self.fields.iter().find(|f| f.0 == k).map(|f| f.1.parse().unwrap()).unwrap()
    }
    fn b(&self, k: u64) -> Vec<u8> {
        let s = &self.fields.iter().find(|f| f.0 == k).unwrap().1;
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    fn raw(&self, k: u64) -> String {
        self.fields.iter().find(|f| f.0 == k).unwrap().1.clone()
    }
}

/// Render one value as text (nested values too), for comparisons.
fn render(r: &mut Reader<'_>) -> String {
    match r.next_item().unwrap() {
        Item::Uint(v) => v.to_string(),
        Item::Nint(v) => format!("-{}", v + 1),
        Item::Bytes(b) => b.iter().map(|x| format!("{x:02x}")).collect(),
        Item::Text(t) => t.to_string(),
        Item::Bool(b) => b.to_string(),
        Item::Null => "null".into(),
        Item::Array(n) => format!("[{}]", (0..n).map(|_| render(r)).collect::<Vec<_>>().join(",")),
        Item::Map(n) => format!("{{{}}}", (0..n).map(|_| format!("{}:{}", render(r), render(r))).collect::<Vec<_>>().join(",")),
    }
}

fn parse(out: &[u8]) -> Ans {
    let mut r = Reader::new(out, &Limits::CONTROL).expect("an answer in the profile");
    let Some(Item::Map(n)) = r.next_item() else { panic!("not a map") };
    let mut a = Ans::default();
    for _ in 0..n {
        let Some(Item::Uint(k)) = r.next_item() else { panic!() };
        match k {
            5 => {
                let Some(Item::Map(m)) = r.next_item() else { panic!() };
                for _ in 0..m {
                    let Some(Item::Uint(f)) = r.next_item() else { panic!() };
                    a.fields.push((f, render(&mut r)));
                }
            }
            7 => {
                let Some(Item::Map(m)) = r.next_item() else { panic!() };
                for _ in 0..m {
                    let Some(Item::Uint(f)) = r.next_item() else { panic!() };
                    let Some(Item::Uint(v)) = r.next_item() else { panic!() };
                    if f == 0 {
                        a.error = v;
                    } else {
                        a.detail = Some(v);
                    }
                }
            }
            _ => {
                r.skip();
            }
        }
    }
    a
}

thread_local! {
    /// The answer buffer's size in this test: a datagram's worth where a test sets it.
    static OUT: std::cell::Cell<usize> = const { std::cell::Cell::new(65_536) };
}

/// A node: the core and its store, on a direct engine or through the event loop's cache.
trait Node {
    fn call(&mut self, who: &Who, now: u64, msg: &[u8], data: &[u8]) -> (Ans, Vec<u8>);
    fn tick(&mut self, now: u64);
    fn schedule(&mut self, s: Option<Schedule>);
    /// Flip one bit of the stored block that holds exactly `block`.
    fn damage(&mut self, block: &[u8]);
    fn staged(&self) -> (usize, u64);
    fn recount_wait(&self) -> u64;
    /// The core as after a restart of the node: a new one, on the same volume.
    fn restart(&mut self);
    fn snapshot_skipped(&self) -> bool;
}

fn flip(disk: &mut Ram, block: &[u8]) {
    let b = disk.blocks.iter_mut().find(|b| b[..] == *block).expect("the block is on the disk");
    b[100] ^= 4;
}

fn chunk(blocks: usize, seed: u8) -> Vec<u8> {
    (0..blocks * BLOCK).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

fn sha(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

thread_local! {
    /// The node does not know the time: the harness gives the core no wall clock.
    static NO_CLOCK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The wall clock the harness gives the core: the same number as `now`, unless the node has none.
fn wall(now: u64) -> Option<u64> {
    (!NO_CLOCK.with(|c| c.get())).then_some(now)
}

struct Direct {
    fs: Fs<'static, Ram>,
    core: Core<'static>,
}

fn direct() -> Direct {
    direct_of(DISK)
}

fn direct_of(blocks: usize) -> Direct {
    let mut d = Ram::new(blocks);
    Fs::format(&mut d).unwrap();
    let bitmap = Box::leak(vec![0u64; hpsf::Space::words(blocks as u64)].into_boxed_slice());
    let node = Box::leak(Box::new([0u8; BLOCK]));
    let mut fs = Fs::mount(d, bitmap, node).unwrap();
    fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
    fs.forget_transfers().unwrap();
    let hashes = Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice());
    Direct { fs, core: Core::new([7; 32], hashes) }
}

impl Node for Direct {
    fn call(&mut self, who: &Who, now: u64, msg: &[u8], data: &[u8]) -> (Ans, Vec<u8>) {
        let (mut out, mut data_out) = (vec![0u8; OUT.with(|o| o.get())], vec![0u8; 4 << 20]);
        self.core.set_wall_clock(wall(now));
        let r = self.core.handle(&mut self.fs, who, now, msg, data, &mut out, &mut data_out).expect("a direct engine never waits");
        (parse(&out[..r.len]), data_out[..r.data].to_vec())
    }
    fn tick(&mut self, now: u64) {
        self.core.set_wall_clock(wall(now));
        self.core.tick(&mut self.fs, now).unwrap();
    }
    fn damage(&mut self, block: &[u8]) {
        flip(self.fs.dev_mut(), block);
    }
    fn staged(&self) -> (usize, u64) {
        self.core.staged()
    }
    fn recount_wait(&self) -> u64 {
        self.core.recount_wait()
    }
    fn restart(&mut self) {
        self.core = Core::new([7; 32], Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice()));
    }
    fn snapshot_skipped(&self) -> bool {
        self.core.snapshot_skipped()
    }
    fn schedule(&mut self, s: Option<Schedule>) {
        self.core.set_schedule(s);
        // These tests' periods are seconds long, and they walk once a period, as a day's schedule does.
        if let Some(s) = s {
            self.core.set_walk_every(s.every);
        }
    }
}

/// The event loop: a 32-slot cache and a queue of 64 in front of the disk, served between calls.
struct Looped {
    fs: Fs<'static, CacheDev<'static>>,
    disk: Ram,
    core: Core<'static>,
    waits: u64,
}

fn looped() -> Looped {
    let mut disk = Ram::new(DISK);
    Fs::format(&mut disk).unwrap();
    let slots = Box::leak(vec![Slot::default(); 32].into_boxed_slice());
    let queue = Box::leak(vec![Entry::default(); 64].into_boxed_slice());
    let cache = CacheDev::new(DISK as u64, slots, queue);
    let bitmap = Box::leak(vec![0u64; hpsf::Space::words(DISK as u64)].into_boxed_slice());
    let node = Box::leak(Box::new([0u8; BLOCK]));
    let mut fs = Fs::attach(cache, bitmap, node).unwrap();
    fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
    let hashes = Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice());
    let mut l = Looped { fs, disk, core: Core::new([7; 32], hashes), waits: 0 };
    l.until(|fs| fs.run(|fs| fs.forget_transfers()).map_err(|_| Wait));
    l
}

impl Looped {
    fn serve(&mut self) {
        let cache = self.fs.dev_mut();
        while let Some(r) = cache.next_request() {
            match r {
                Request::Write(n, d) => {
                    let d = *d;
                    self.disk.write(n, &d).unwrap()
                }
                Request::Flush(_) => self.disk.flush().unwrap(),
            }
            cache.done();
        }
        let missing: Vec<u64> = cache.missing().iter().copied().filter(|m| *m != u64::MAX).collect();
        for n in missing {
            let mut b = [0u8; BLOCK];
            self.disk.read(n, &mut b).unwrap();
            cache.fill(n, &b);
        }
    }

    fn until<R>(&mut self, mut f: impl FnMut(&mut Fs<'static, CacheDev<'static>>) -> Result<R, Wait>) -> R {
        for _ in 0..100_000 {
            match f(&mut self.fs) {
                Ok(r) => {
                    self.serve();
                    return r;
                }
                Err(Wait) => {
                    self.waits += 1;
                    self.serve();
                }
            }
        }
        panic!("never completed")
    }
}

impl Node for Looped {
    fn call(&mut self, who: &Who, now: u64, msg: &[u8], data: &[u8]) -> (Ans, Vec<u8>) {
        let (mut out, mut data_out) = (vec![0u8; OUT.with(|o| o.get())], vec![0u8; 4 << 20]);
        let core = &mut self.core;
        core.set_wall_clock(wall(now));
        let r: Reply = {
            let mut waits = 0;
            let r = loop {
                match core.handle(&mut self.fs, who, now, msg, data, &mut out, &mut data_out) {
                    Ok(r) => break r,
                    Err(Wait) => {
                        waits += 1;
                        assert!(waits < 100_000, "never completed");
                        let cache = self.fs.dev_mut();
                        while let Some(q) = cache.next_request() {
                            match q {
                                Request::Write(n, d) => {
                                    let d = *d;
                                    self.disk.write(n, &d).unwrap()
                                }
                                Request::Flush(_) => self.disk.flush().unwrap(),
                            }
                            cache.done();
                        }
                        let missing: Vec<u64> = cache.missing().iter().copied().filter(|m| *m != u64::MAX).collect();
                        for n in missing {
                            let mut b = [0u8; BLOCK];
                            self.disk.read(n, &mut b).unwrap();
                            cache.fill(n, &b);
                        }
                    }
                }
            };
            self.waits += waits;
            r
        };
        // The answer may leave only once its commit is durable (section 8): serve the queue, then check.
        self.serve();
        assert!(self.fs.dev_mut().durable() >= r.durable_after, "answer before its commit is durable: {:?}, durable {} < {}", parse(&out[..r.len]), self.fs.dev_mut().durable(), r.durable_after);
        (parse(&out[..r.len]), data_out[..r.data].to_vec())
    }
    fn staged(&self) -> (usize, u64) {
        self.core.staged()
    }
    fn recount_wait(&self) -> u64 {
        self.core.recount_wait()
    }
    fn restart(&mut self) {
        self.core = Core::new([7; 32], Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice()));
    }
    fn snapshot_skipped(&self) -> bool {
        self.core.snapshot_skipped()
    }
    fn schedule(&mut self, s: Option<Schedule>) {
        self.core.set_schedule(s);
        // These tests' periods are seconds long, and they walk once a period, as a day's schedule does.
        if let Some(s) = s {
            self.core.set_walk_every(s.every);
        }
    }
    fn damage(&mut self, block: &[u8]) {
        self.serve();
        flip(&mut self.disk, block);
        // The cache may hold the block as it was.
        self.fs.dev_mut().forget();
    }
    fn tick(&mut self, now: u64) {
        let core = &mut self.core;
        core.set_wall_clock(wall(now));
        let (fs, disk) = (&mut self.fs, &mut self.disk);
        loop {
            match core.tick(fs, now) {
                Ok(()) => break,
                Err(Wait) => {
                    let cache = fs.dev_mut();
                    while let Some(q) = cache.next_request() {
                        if let Request::Write(n, d) = q {
                            let d = *d;
                            disk.write(n, &d).unwrap()
                        } else {
                            disk.flush().unwrap()
                        }
                        cache.done();
                    }
                    let missing: Vec<u64> = cache.missing().iter().copied().filter(|m| *m != u64::MAX).collect();
                    for n in missing {
                        let mut b = [0u8; BLOCK];
                        disk.read(n, &mut b).unwrap();
                        cache.fill(n, &b);
                    }
                }
            }
        }
        self.serve();
    }
}

thread_local! {
    /// The time [`upload`] and [`commit`] send their requests at.
    static AT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Upload object `id` of namespace `ns` with `chunks` (from base generation `base`): the commit's answer.
fn upload(n: &mut dyn Node, who: &Who, ns: u64, id: u64, base: u64, chunks: &[Vec<u8>], manifest: &[u8]) -> Ans {
    let at = AT.with(|a| a.get());
    let (a, _) = n.call(who, at, &req(msg::BEGIN_PUT, 1, ns, &[(0, V::U(id)), (1, V::U(chunks.len() as u64)), (2, V::U(base))]), &[]);
    if a.error != 0 {
        return a;
    }
    let (t, token) = (a.u(0), a.b(1));
    for (i, c) in chunks.iter().enumerate() {
        let (p, _) = n.call(who, at, &req(msg::PUT_CHUNK, 2, ns, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(i as u64))]), c);
        if p.error != 0 {
            return p;
        }
        assert_eq!(p.b(1), sha(c).to_vec());
    }
    let hashes: Vec<[u8; 32]> = chunks.iter().map(|c| sha(c)).collect();
    commit(n, who, ns, t, &token, id, base, &hashes, manifest)
}

#[allow(clippy::too_many_arguments)]
fn commit(n: &mut dyn Node, who: &Who, ns: u64, t: u64, token: &[u8], id: u64, base: u64, hashes: &[[u8; 32]], manifest: &[u8]) -> Ans {
    n.call(who, AT.with(|a| a.get()), &req(msg::COMMIT_OBJECT, 3, ns, &[(0, V::U(t)), (1, V::B(token.to_vec())), (2, V::Hashes(hashes.to_vec())), (3, V::B(manifest.to_vec())), (4, V::U(id)), (5, V::U(base))]), &[]).0
}

/// The data commands end to end; returns every answer, to compare the two engines.
fn script(n: &mut dyn Node) -> Vec<Ans> {
    let me = dev(1);
    let mut log = vec![];
    let chunks = vec![chunk(1, 1), chunk(40, 2), chunk(1024, 3), chunk(3, 4)];
    let c = upload(n, &me, 1, 42, 0, &chunks, b"manifest-42");
    assert_eq!((c.error, c.u(0), c.u(1), c.u(2)), (0, 42, 1, 1), "{c:?}");
    log.push(c);
    // Its manifest, then every chunk, read back whole.
    let (g, _) = n.call(&me, 0, &req(msg::GET_OBJECT, 4, 1, &[(0, V::U(42))]), &[]);
    assert_eq!((g.error, g.u(0), g.u(1), g.b(2)), (0, 1, 4, b"manifest-42".to_vec()));
    log.push(g);
    for (i, c) in chunks.iter().enumerate() {
        let (a, d) = n.call(&me, 0, &req(msg::GET_OBJECT, 5, 1, &[(0, V::U(42)), (1, V::U(i as u64))]), &[]);
        assert_eq!(a.error, 0, "{a:?}");
        assert!(d == *c, "chunk {i} read back");
        log.push(a);
    }
    // A second generation, from the right base; then a list and the status.
    let c2 = upload(n, &me, 1, 42, 1, &[chunk(2, 9)], b"manifest-42b");
    assert_eq!((c2.error, c2.u(1)), (0, 2));
    log.push(c2);
    for id in [7u64, 100, 3] {
        log.push(upload(n, &me, 1, id, 0, &[chunk(1, id as u8)], format!("m{id}").as_bytes()));
    }
    log.push(upload(n, &me, 2, 5, 0, &[chunk(1, 50)], b"other namespace"));
    let (l, _) = n.call(&me, 0, &req(msg::LIST_OBJECTS, 6, 1, &[(1, V::U(3))]), &[]);
    assert_eq!((l.error, l.raw(1).as_str()), (0, "100"), "{l:?}");
    assert!(l.raw(0).starts_with("[[3,1,1,") && l.raw(0).contains("[42,2,1,"), "{l:?}");
    let (l2, _) = n.call(&me, 0, &req(msg::LIST_OBJECTS, 7, 1, &[(0, V::U(100))]), &[]);
    assert_eq!(l2.raw(1), "null", "the namespace's last page: namespace 2 is not listed");
    assert!(l2.raw(0).starts_with("[[100,1,1,") && !l2.raw(0).contains("],["), "{l2:?}");
    log.push(l);
    log.push(l2);
    let (s, _) = n.call(&me, 0, &req(msg::GET_STORAGE_STATUS, 8, 1, &[]), &[]);
    assert_eq!((s.error, s.u(1), s.u(3)), (0, DISK as u64, 0));
    log.push(s);
    // Delete with the right base, then again: the same result.
    let (d1, _) = n.call(&me, 0, &req(msg::DELETE_OBJECT, 9, 1, &[(0, V::U(7)), (1, V::U(1))]), &[]);
    let (d2, _) = n.call(&me, 0, &req(msg::DELETE_OBJECT, 9, 1, &[(0, V::U(7)), (1, V::U(1))]), &[]);
    assert_eq!((d1.error, d2.error), (0, 0));
    let (gone, _) = n.call(&me, 0, &req(msg::GET_OBJECT, 10, 1, &[(0, V::U(7))]), &[]);
    assert_eq!(gone.error, code::NOT_FOUND);
    log.extend([d1, d2, gone]);
    log
}

#[test]
fn the_data_commands_end_to_end() {
    script(&mut direct());
}

#[test]
fn through_the_event_loop_the_answers_are_the_same_and_wait_for_their_commit() {
    let a = script(&mut direct());
    let mut l = looped();
    let b = script(&mut l);
    assert_eq!(a, b);
    assert!(l.waits > 100, "the event loop really waited ({} times)", l.waits);
    println!("HSP core through the event loop: {} answers identical to the direct engine, {} waits served", a.len(), l.waits);
}

#[test]
fn a_duplicate_commit_has_the_same_result_even_after_a_restart() {
    let me = dev(1);
    let mut n = direct();
    let chunks = [chunk(1, 1), chunk(2, 2)];
    let (a, _) = n.call(&me, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(9)), (1, V::U(2)), (2, V::U(0))]), &[]);
    let (t, token) = (a.u(0), a.b(1));
    for (i, c) in chunks.iter().enumerate() {
        n.call(&me, 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(i as u64))]), c);
    }
    let hashes: Vec<_> = chunks.iter().map(|c| sha(c)).collect();
    let first = commit(&mut n, &me, 1, t, &token, 9, 0, &hashes, b"m");
    let again = commit(&mut n, &me, 1, t, &token, 9, 0, &hashes, b"m");
    assert_eq!(first.error, 0);
    assert_eq!(first, again, "the answer kept with the transfer");
    // The node restarts: it forgets the transfer. The same commit is recognised by the object it made.
    n.core = Core::new([8; 32], Box::leak(vec![[0u8; 32]; 64].into_boxed_slice()));
    n.fs.forget_transfers().unwrap();
    let after = commit(&mut n, &me, 1, t, &token, 9, 0, &hashes, b"m");
    assert_eq!((after.error, after.u(1)), (0, 1), "{after:?}");
    // Not the same object: no answer is made up.
    let other = commit(&mut n, &me, 1, t, &token, 9, 0, &hashes, b"another manifest");
    assert_eq!(other.error, code::BAD_TRANSFER);
    let (g, _) = n.call(&me, 0, &req(msg::GET_OBJECT, 4, 1, &[(0, V::U(9))]), &[]);
    assert_eq!(g.u(0), 1, "one generation, however many times the commit was sent");
}

#[test]
fn a_concurrent_modification_is_an_explicit_conflict() {
    let (alice, bob) = (dev(1), dev(2));
    let mut n = direct();
    // Both start from "no object"; Alice commits first.
    let (a, _) = n.call(&alice, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(5)), (1, V::U(1)), (2, V::U(0))]), &[]);
    let (b, _) = n.call(&bob, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(5)), (1, V::U(1)), (2, V::U(0))]), &[]);
    let (ca, cb) = (chunk(1, 1), chunk(1, 2));
    n.call(&alice, 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(a.u(0))), (1, V::B(a.b(1))), (2, V::U(0))]), &ca);
    n.call(&bob, 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(b.u(0))), (1, V::B(b.b(1))), (2, V::U(0))]), &cb);
    let ra = commit(&mut n, &alice, 1, a.u(0), &a.b(1), 5, 0, &[sha(&ca)], b"alice");
    let rb = commit(&mut n, &bob, 1, b.u(0), &b.b(1), 5, 0, &[sha(&cb)], b"bob");
    assert_eq!(ra.error, 0);
    assert_eq!((rb.error, rb.detail), (code::CONFLICT, Some(1)), "Bob is told the generation it is at");
    let (g, _) = n.call(&alice, 0, &req(msg::GET_OBJECT, 3, 1, &[(0, V::U(5))]), &[]);
    assert_eq!((g.u(0), g.b(2)), (1, b"alice".to_vec()), "Bob's commit changed nothing");
    // A delete from a stale base is refused too; a new upload from a stale base is refused at once.
    let (d, _) = n.call(&bob, 0, &req(msg::DELETE_OBJECT, 4, 1, &[(0, V::U(5)), (1, V::U(0))]), &[]);
    assert_eq!((d.error, d.detail), (code::CONFLICT, Some(1)));
    let (s, _) = n.call(&bob, 0, &req(msg::BEGIN_PUT, 5, 1, &[(0, V::U(5)), (1, V::U(1)), (2, V::U(0))]), &[]);
    assert_eq!((s.error, s.detail), (code::CONFLICT, Some(1)));
    // From the generation it is at, Bob's change goes through.
    let ok = upload(&mut n, &bob, 1, 5, 1, &[cb.clone()], b"bob");
    assert_eq!((ok.error, ok.u(1)), (0, 2));
}

#[test]
fn a_resumed_transfer_is_told_what_is_missing() {
    let me = dev(1);
    for node in [&mut direct() as &mut dyn Node, &mut looped()] {
        let (a, _) = node.call(&me, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(1)), (1, V::U(300)), (2, V::U(0))]), &[]);
        let (t, token) = (a.u(0), a.b(1));
        for i in [0u64, 2, 5, 6, 299] {
            node.call(&me, 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(i))]), &chunk(1, i as u8));
        }
        let (r, _) = node.call(&me, 0, &req(msg::RESUME_TRANSFER, 3, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
        assert_eq!(r.raw(0), "[[1,2],[3,5],[7,299]]");
        assert_eq!(r.raw(1), "false");
        // Committing now is refused as incomplete, and changes nothing.
        let hashes: Vec<_> = (0..300).map(|i| sha(&chunk(1, i as u8))).collect();
        let c = commit(node, &me, 1, t, &token, 1, 0, &hashes, b"m");
        assert_eq!(c.error, code::INCOMPLETE, "{c:?}");
    }
}

#[test]
fn rights_tokens_and_devices_are_enforced() {
    let mut n = direct();
    let me = dev(1);
    let reader = Who { device: 1, rights: Rights { read: true, ..Rights::default() }, volume: Volume::default() };
    let (a, _) = n.call(&reader, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(1)), (1, V::U(1)), (2, V::U(0))]), &[]);
    assert_eq!(a.error, code::DENIED);
    let (a, _) = n.call(&me, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(1)), (1, V::U(1)), (2, V::U(0))]), &[]);
    let (t, mut token) = (a.u(0), a.b(1));
    // Another device cannot use this transfer, even with its token; a changed token is refused.
    let (p, _) = n.call(&dev(2), 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(0))]), &chunk(1, 0));
    assert_eq!(p.error, code::BAD_TRANSFER);
    token[0] ^= 1;
    let (p, _) = n.call(&me, 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(t)), (1, V::B(token)), (2, V::U(0))]), &chunk(1, 0));
    assert_eq!(p.error, code::BAD_TRANSFER);
    // Eight uploads at once per device; the ninth waits for one to finish.
    for i in 0..7 {
        let (b, _) = n.call(&me, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(10 + i)), (1, V::U(1)), (2, V::U(0))]), &[]);
        assert_eq!(b.error, 0);
    }
    let (b, _) = n.call(&me, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(20)), (1, V::U(1)), (2, V::U(0))]), &[]);
    assert_eq!(b.error, code::TOO_MANY);
    let (s, _) = n.call(&reader, 0, &req(msg::GET_STORAGE_STATUS, 1, 1, &[]), &[]);
    assert_eq!(s.error, code::DENIED);
}

#[test]
fn an_idle_transfer_is_dropped_with_its_chunks() {
    let me = dev(1);
    for node in [&mut direct() as &mut dyn Node, &mut looped()] {
        let (a, _) = node.call(&me, 100, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(1)), (1, V::U(2)), (2, V::U(0))]), &[]);
        let (t, token) = (a.u(0), a.b(1));
        node.call(&me, 110, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(0))]), &chunk(1, 0));
        node.tick(170);
        let (r, _) = node.call(&me, 170, &req(msg::RESUME_TRANSFER, 3, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
        assert_eq!(r.error, 0, "60 s idle is not over the limit");
        node.tick(231);
        let (r, _) = node.call(&me, 231, &req(msg::RESUME_TRANSFER, 3, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
        assert_eq!(r.error, code::BAD_TRANSFER);
    }
}

/// What an upload that is never finished keeps: the node can say it without reading the disk.
#[test]
fn the_blocks_unfinished_uploads_hold_are_counted() {
    let me = dev(1);
    for node in [&mut direct() as &mut dyn Node, &mut looped()] {
        assert_eq!(node.staged(), (0, 0));
        let (a, _) = node.call(&me, 100, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(1)), (1, V::U(3)), (2, V::U(0))]), &[]);
        let (t, token) = (a.u(0), a.b(1));
        let put = |node: &mut dyn Node, request: u64, index: u64, part: Option<(u64, u64)>, data: &[u8]| {
            let mut f = vec![(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(index))];
            if let Some((of, at)) = part {
                f.push((3, V::U(of)));
                f.push((4, V::U(at)));
            }
            node.call(&me, 110, &req(msg::PUT_CHUNK, request, 1, &f), data).0
        };
        assert_eq!(node.staged(), (1, 0));
        // A small chunk, and one large enough to be written in steps.
        assert_eq!(put(node, 2, 0, None, &chunk(4, 0)).error, 0);
        assert_eq!(node.staged(), (1, 4));
        assert_eq!(put(node, 3, 1, None, &chunk(40, 1)).error, 0);
        assert_eq!(node.staged(), (1, 44));
        // The same chunk staged again, shorter: counted once, at its new length.
        assert_eq!(put(node, 4, 0, None, &chunk(2, 2)).error, 0);
        assert_eq!(node.staged(), (1, 42));
        // A chunk in parts is counted whole from its first part: its blocks are reserved.
        let whole = chunk(8, 3);
        assert_eq!(put(node, 5, 2, Some((8, 0)), &whole[..2 * 4096]).error, 0);
        assert_eq!(node.staged(), (1, 50));
        assert_eq!(put(node, 6, 2, Some((8, 2)), &whole[2 * 4096..]).error, 0);
        assert_eq!(node.staged(), (1, 50));
        // A second upload, left alone until it goes idle.
        let (b, _) = node.call(&me, 120, &req(msg::BEGIN_PUT, 7, 1, &[(0, V::U(2)), (1, V::U(1)), (2, V::U(0))]), &[]);
        node.call(&me, 120, &req(msg::PUT_CHUNK, 8, 1, &[(0, V::U(b.u(0))), (1, V::B(b.b(1))), (2, V::U(0))]), &chunk(3, 4));
        assert_eq!(node.staged(), (2, 53));
        let hashes = [sha(&chunk(2, 2)), sha(&chunk(40, 1)), sha(&whole)];
        assert_eq!(commit(node, &me, 1, t, &token, 1, 0, &hashes, b"m").error, 0);
        assert_eq!(node.staged(), (1, 3), "a committed upload is an object, not staged space");
        node.tick(181);
        assert_eq!(node.staged(), (0, 0), "an upload that went idle is dropped");
    }
}

#[test]
fn a_node_given_a_longer_idle_time_keeps_a_transfer_that_long() {
    let me = dev(1);
    let mut n = direct();
    n.core.set_idle(900);
    let (a, _) = n.call(&me, 100, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(1)), (1, V::U(2)), (2, V::U(0))]), &[]);
    let (t, token) = (a.u(0), a.b(1));
    n.call(&me, 110, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(0))]), &chunk(1, 0));
    // Ten minutes away: the transfer is there and says which chunk it lacks. Asking counts as use.
    n.tick(710);
    let (r, _) = n.call(&me, 710, &req(msg::RESUME_TRANSFER, 3, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
    assert_eq!(r.error, 0);
    n.tick(1610);
    let (r, _) = n.call(&me, 1610, &req(msg::RESUME_TRANSFER, 4, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
    assert_eq!(r.error, 0, "900 s idle is not over the limit");
    n.tick(2511);
    let (r, _) = n.call(&me, 2511, &req(msg::RESUME_TRANSFER, 5, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
    assert_eq!(r.error, code::BAD_TRANSFER);
    // The time is held between a minute and a day.
    for (asked, kept) in [(0, 60), (10, 60), (1 << 40, 86_400)] {
        for (at, error) in [(kept, 0), (kept + 1, code::BAD_TRANSFER)] {
            let mut n = direct();
            n.core.set_idle(asked);
            let (a, _) = n.call(&me, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(1)), (1, V::U(2)), (2, V::U(0))]), &[]);
            let (t, token) = (a.u(0), a.b(1));
            n.tick(at);
            assert_eq!(n.call(&me, at, &req(msg::RESUME_TRANSFER, 2, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]).0.error, error, "{asked} {at}");
        }
    }
}

#[test]
fn malformed_messages_are_refused_and_never_panic() {
    let mut n = direct();
    let me = dev(1);
    let good = req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(1)), (1, V::U(1)), (2, V::U(0))]);
    // Version 2, namespace 0, an unknown command, an unknown payload key, a critical extension.
    let cases: Vec<(Vec<u8>, u64)> = vec![
        ({
            let mut b = good.clone();
            b[2] = 2;
            b
        }, code::UNSUPPORTED_VERSION),
        (req(msg::BEGIN_PUT, 1, 0, &[]), code::BAD_MESSAGE),
        (req(0x99, 1, 1, &[]), code::UNKNOWN_COMMAND),
        (req(msg::GET_OBJECT, 1, 1, &[(0, V::U(1)), (9, V::U(1))]), code::BAD_MESSAGE),
        (req(msg::GET_STORAGE_STATUS, 1, 1, &[(0, V::U(1))]), code::BAD_MESSAGE),
        (vec![0xa0], code::BAD_MESSAGE),
        (vec![], code::BAD_MESSAGE),
    ];
    for (m, want) in cases {
        let (a, _) = n.call(&me, 0, &m, &[]);
        assert_eq!(a.error, want, "{m:02x?}");
    }
    {
        let mut buf = vec![0u8; 256];
        let mut w = Writer::new(&mut buf);
        w.map(6);
        for (k, v) in [(0, 1), (1, msg::GET_STORAGE_STATUS), (2, 1), (3, 1)] {
            w.uint(k);
            w.uint(v);
        }
        w.uint(5);
        w.map(0);
        w.uint(6);
        w.map(1);
        w.uint(77);
        w.array(2);
        w.bool(true);
        w.null();
        let m = w.finish().unwrap().to_vec();
        assert_eq!(n.call(&me, 0, &m, &[]).0.error, code::UNSUPPORTED_EXTENSION);
    }
    // Every prefix and many single-byte changes of a good message: an answer in the profile, never a panic.
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for cut in 0..good.len() {
        let (a, _) = n.call(&me, 0, &good[..cut], &[]);
        assert_ne!(a.error, 0);
    }
    for _ in 0..20_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let mut m = good.clone();
        let i = (x as usize) % m.len();
        m[i] = (x >> 32) as u8;
        n.call(&me, 0, &m, &[]);
    }
}

/// Snapshots of the whole volume: taken (and sent again), listed, restored by the owner only, deleted only once
/// unlocked. The same answers on the direct engine and through the event loop.
fn snapshots(n: &mut dyn Node) -> Vec<Ans> {
    let me = dev(1);
    let owner = Who { device: 9, rights: ALL, volume: Volume { snapshot: true, owner: true } };
    let mut log = vec![];
    let first = upload(n, &me, 1, 1, 0, &[chunk(1, 1)], b"v1");
    assert_eq!(first.u(1), 1);
    let take = req(msg::CREATE_SNAPSHOT, 1, 1, &[(0, V::U(3)), (1, V::U(1000)), (2, V::B(b"daily".to_vec()))]);
    let (s1, _) = n.call(&me, 0, &take, &[]);
    let (s2, _) = n.call(&me, 0, &take, &[]);
    assert_eq!((s1.error, s1.u(0)), (0, 3), "{s1:?}");
    assert_eq!(s1, s2, "a snapshot sent again is answered again, not taken twice");
    let (s3, _) = n.call(&me, 0, &req(msg::CREATE_SNAPSHOT, 2, 1, &[(0, V::U(3)), (1, V::U(1000)), (2, V::B(b"other".to_vec()))]), &[]);
    assert_eq!(s3.error, code::EXISTS);
    // The object moves on; the snapshot keeps generation 1.
    let second = upload(n, &me, 1, 1, 1, &[chunk(1, 2)], b"v2");
    assert_eq!(second.u(1), 2);
    let (l, _) = n.call(&me, 0, &req(msg::LIST_SNAPSHOTS, 3, 1, &[]), &[]);
    assert_eq!((l.error, l.raw(1).as_str()), (0, "null"));
    assert_eq!(l.raw(0), format!("[[3,{},1000,{}]]", s1.u(1), "6461696c79"));
    // Only the owner restores (it changes every namespace).
    let (r1, _) = n.call(&me, 0, &req(msg::RESTORE_SNAPSHOT, 4, 1, &[(0, V::U(3))]), &[]);
    assert_eq!(r1.error, code::DENIED);
    let (r2, _) = n.call(&owner, 0, &req(msg::RESTORE_SNAPSHOT, 4, 1, &[(0, V::U(3))]), &[]);
    assert_eq!(r2.error, 0, "{r2:?}");
    let (g, _) = n.call(&me, 0, &req(msg::GET_OBJECT, 5, 1, &[(0, V::U(1))]), &[]);
    assert_eq!((g.u(0), g.b(2)), (1, b"v1".to_vec()), "the object as the snapshot had it");
    // Locked until 1000: refused before, with the time; removed after; removed again is no error.
    let del = req(msg::DELETE_SNAPSHOT, 6, 1, &[(0, V::U(3))]);
    let (d1, _) = n.call(&me, 500, &del, &[]);
    assert_eq!((d1.error, d1.detail), (code::LOCKED, Some(1000)));
    let (d2, _) = n.call(&me, 1000, &del, &[]);
    let (d3, _) = n.call(&me, 1000, &del, &[]);
    assert_eq!((d2.error, d3.error), (0, 0));
    let (l2, _) = n.call(&me, 0, &req(msg::LIST_SNAPSHOTS, 7, 1, &[]), &[]);
    assert_eq!(l2.raw(0), "[]");
    log.extend([first, s1, s2, s3, second, l, r1, r2, g, d1, d2, d3, l2]);
    log
}

#[test]
fn snapshots_are_taken_listed_restored_by_the_owner_and_deleted_once_unlocked() {
    let a = snapshots(&mut direct());
    let b = snapshots(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// What the kernel's service gives an answer: one datagram (1400 bytes). Lists page by size, so every answer fits
/// and every entry is listed once.
fn lists_in_a_datagram(n: &mut dyn Node) -> Vec<Ans> {
    const DATAGRAM: usize = 1400;
    let me = dev(1);
    let mut log = vec![];
    // Ten objects with manifests of 100 to 1,000 bytes; three snapshots with full labels.
    for id in 1..=10u64 {
        let a = upload(n, &me, 1, id, 0, &[chunk(1, id as u8)], &vec![id as u8; 100 * id as usize]);
        assert_eq!(a.error, 0, "{a:?}");
    }
    for number in 0..3u64 {
        let (a, _) = n.call(&me, 0, &req(msg::CREATE_SNAPSHOT, 50 + number, 1, &[(0, V::U(number)), (1, V::U(0)), (2, V::B(vec![number as u8; 512]))]), &[]);
        assert_eq!(a.error, 0, "{a:?}");
    }
    // A transfer of 300 chunks with every other one staged: 150 missing ranges.
    let (t, _) = n.call(&me, 0, &req(msg::BEGIN_PUT, 60, 1, &[(0, V::U(11)), (1, V::U(300)), (2, V::U(0))]), &[]);
    assert_eq!(t.error, 0, "{t:?}");
    let (transfer, token) = (t.u(0), t.b(1));
    for j in (0..300u64).step_by(2) {
        let c = chunk(1, j as u8);
        let (a, _) = n.call(&me, 0, &req(msg::PUT_CHUNK, 100 + j, 1, &[(0, V::U(transfer)), (1, V::B(token.clone())), (2, V::U(j))]), &c);
        assert_eq!(a.error, 0, "{a:?}");
    }
    OUT.with(|o| o.set(DATAGRAM));
    let (mut seen, mut cursor, mut pages) = (vec![], 0u64, 0);
    loop {
        let (l, _) = n.call(&me, 0, &req(msg::LIST_OBJECTS, 500 + pages, 1, &[(0, V::U(cursor))]), &[]);
        assert_eq!(l.error, 0, "a page fits the datagram: {l:?}");
        let page = l.raw(0);
        seen.extend(page.trim_matches(|c| c == '[' || c == ']').split("],[").filter(|e| !e.is_empty()).map(|e| e.split(',').next().unwrap().parse::<u64>().unwrap()));
        pages += 1;
        log.push(l.clone());
        match l.raw(1).as_str() {
            "null" => break,
            c => cursor = c.parse().unwrap(),
        }
    }
    assert_eq!(seen, (1..=10).collect::<Vec<u64>>(), "every object once, in order");
    assert!(pages > 2, "more than one page: {pages}");
    let (mut snaps, mut cursor) = (0, 0u64);
    loop {
        let (l, _) = n.call(&me, 0, &req(msg::LIST_SNAPSHOTS, 600 + snaps, 1, &[(0, V::U(cursor))]), &[]);
        assert_eq!(l.error, 0, "{l:?}");
        snaps += l.raw(0).matches("],[").count() as u64 + u64::from(l.raw(0) != "[]");
        log.push(l.clone());
        match l.raw(1).as_str() {
            "null" => break,
            c => cursor = c.parse().unwrap(),
        }
    }
    assert_eq!(snaps, 3);
    let (r, _) = n.call(&me, 0, &req(msg::RESUME_TRANSFER, 700, 1, &[(0, V::U(transfer)), (1, V::B(token))]), &[]);
    assert_eq!((r.error, r.raw(1).as_str()), (0, "true"), "{r:?}");
    assert!(r.raw(0).starts_with("[[1,2],[3,4],"));
    log.push(r);
    OUT.with(|o| o.set(65_536));
    log
}

#[test]
fn lists_page_by_size_so_every_answer_fits_one_datagram() {
    let a = lists_in_a_datagram(&mut direct());
    let b = lists_in_a_datagram(&mut looped());
    assert_eq!(a, b, "the same pages through the event loop");
}

/// `VERIFY_OBJECT`: the node reads an object's chunks again and checks them, 16 MiB a command; a damaged chunk is
/// named, not served. Nothing of the object is sent.
fn verify(n: &mut dyn Node) -> Vec<Ans> {
    let me = dev(1);
    let reader = Who { device: 2, rights: Rights { read: true, ..Rights::default() }, volume: Volume::default() };
    let nobody = Who { device: 3, rights: Rights::default(), volume: Volume::default() };
    let mut log = vec![];
    // Five 4 MiB chunks and a small one: more than one command's 16 MiB.
    let chunks: Vec<Vec<u8>> = (0..5).map(|i| chunk(1024, 10 + i)).chain([chunk(3, 99)]).collect();
    let up = upload(n, &me, 1, 7, 0, &chunks, b"video");
    assert_eq!(up.error, 0, "{up:?}");
    let ask = |n: &mut dyn Node, who: &Who, request: u64, first: Option<u64>| {
        let mut f = vec![(0, V::U(7))];
        f.extend(first.map(|c| (1, V::U(c))));
        let (a, data) = n.call(who, 0, &req(msg::VERIFY_OBJECT, request, 1, &f), &[]);
        assert!(data.is_empty(), "a verify sends no data");
        a
    };
    let a = ask(n, &reader, 10, None);
    assert_eq!((a.error, a.u(0), a.raw(1).as_str(), a.raw(2).as_str()), (0, up.u(1), "4", "null"), "four chunks, then carry on: {a:?}");
    let b = ask(n, &reader, 11, Some(4));
    assert_eq!((b.error, b.raw(1).as_str(), b.raw(2).as_str()), (0, "null", "null"), "{b:?}");
    let denied = ask(n, &nobody, 12, None);
    assert_eq!(denied.error, code::DENIED);
    let (missing, _) = n.call(&reader, 0, &req(msg::VERIFY_OBJECT, 13, 1, &[(0, V::U(8))]), &[]);
    assert_eq!(missing.error, code::NOT_FOUND);
    let past = ask(n, &reader, 14, Some(7));
    assert_eq!(past.error, code::BAD_MESSAGE);
    // One bit of chunk 2 flips on the disk.
    n.damage(&chunks[2][700 * BLOCK..701 * BLOCK]);
    let c = ask(n, &reader, 15, None);
    assert_eq!((c.error, c.raw(1).as_str(), c.raw(2).as_str()), (0, "null", "2"), "the damaged chunk is named: {c:?}");
    // The chunks after it are still checked when asked for.
    let d = ask(n, &reader, 16, Some(3));
    assert_eq!((d.error, d.raw(1).as_str(), d.raw(2).as_str()), (0, "null", "null"), "{d:?}");
    // And a read of the damaged chunk is refused, as before.
    let (g, data) = n.call(&reader, 0, &req(msg::GET_OBJECT, 17, 1, &[(0, V::U(7)), (1, V::U(2))]), &[]);
    assert_eq!((g.error, data.len()), (code::DAMAGED, 0));
    log.extend([up, a, b, denied, missing, past, c, d, g]);
    log
}

#[test]
fn verify_object_checks_chunks_in_bounded_commands_and_names_a_damaged_one() {
    let a = verify(&mut direct());
    let b = verify(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// A full volume: an upload that finds no space has the store reclaim once and is tried again, so space that
/// deletes gave back is used without anyone asking for a reclaim. With nothing to give back, the answer is FULL.
fn full_volume(n: &mut dyn Node) -> Vec<Ans> {
    let me = dev(1);
    let mut log = vec![];
    // Objects of one 64-block chunk until the volume is full.
    let mut stored = 0u64;
    let full = loop {
        let a = upload(n, &me, 1, stored + 1, 0, &[chunk(64, stored as u8)], b"m");
        if a.error != 0 {
            break a;
        }
        stored += 1;
        assert!(stored < 200, "the volume never fills");
    };
    assert_eq!(full.error, code::FULL, "{full:?}");
    // Chunks are taken from the bottom of the volume and metadata from the top: with one search position for
    // both, this volume was full at 58 objects (45% of it), with no free run longer than 52 blocks.
    assert!(stored >= 85, "{stored}");
    // Nothing was deleted: asked again, still full (the reclaim found nothing).
    let again = upload(n, &me, 1, 900, 0, &[chunk(64, 1)], b"m");
    assert_eq!(again.error, code::FULL);
    // Twelve objects are deleted, each its own commit, so the roots that named them leave the ring.
    for id in 1..=12u64 {
        let (d, _) = n.call(&me, 0, &req(msg::DELETE_OBJECT, 700 + id, 1, &[(0, V::U(id)), (1, V::U(1))]), &[]);
        assert_eq!(d.error, 0, "{d:?}");
    }
    // No one asks for a reclaim. The next uploads find the space.
    let mut after = vec![];
    for id in 0..3u64 {
        let a = upload(n, &me, 1, 950 + id, 0, &[chunk(64, 200 + id as u8)], b"m");
        assert_eq!(a.error, 0, "space the deletes gave back is used: {a:?}");
        after.push(a);
    }
    let (g, data) = n.call(&me, 0, &req(msg::GET_OBJECT, 990, 1, &[(0, V::U(951)), (1, V::U(0))]), &[]);
    assert_eq!((g.error, data == chunk(64, 201)), (0, true));
    let (kept, data) = n.call(&me, 0, &req(msg::GET_OBJECT, 991, 1, &[(0, V::U(20)), (1, V::U(0))]), &[]);
    assert_eq!((kept.error, data == chunk(64, 19)), (0, true), "an object that was not deleted is whole");
    log.extend([full, again, g, kept]);
    log.extend(after);
    log
}

#[test]
fn a_full_volume_reclaims_once_and_takes_the_upload() {
    let a = full_volume(&mut direct());
    let b = full_volume(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// The node's own snapshots: one a period, locked, the expired one removed; no device can take their numbers or
/// delete a locked one. (Periods of 100 s here; three kept; each locked for 300 s.)
fn scheduled(n: &mut dyn Node) -> Vec<Ans> {
    let me = dev(1);
    let owner = Who { device: 9, rights: ALL, volume: Volume { snapshot: true, owner: true } };
    let sch = Schedule { every: 100, keep: 3, lock: 300 };
    let mut log = vec![];
    let list = |n: &mut dyn Node, r: u64| n.call(&me, 0, &req(msg::LIST_SNAPSHOTS, r, 1, &[]), &[]).0;
    // A label is the mark and the time the snapshot was taken at: here the start of its period.
    let mark = |period: u64| -> String { b"hp-schd2".iter().copied().chain((period * 100).to_le_bytes()).map(|b| format!("{b:02x}")).collect() };
    // Off until it is set: a tick takes nothing.
    assert_eq!(upload(n, &me, 1, 1, 0, &[chunk(2, 1)], b"v1").error, 0);
    n.tick(1000);
    assert_eq!(list(n, 1).raw(0), "[]");
    n.schedule(Some(sch));
    // The node does not know the time: nothing is taken.
    NO_CLOCK.with(|c| c.set(true));
    n.tick(1000);
    assert_eq!(list(n, 1).raw(0), "[]");
    NO_CLOCK.with(|c| c.set(false));
    // Period 10: its snapshot, number 32 + 10, locked until 1300, labelled with the time.
    n.tick(1000);
    let l = list(n, 2);
    let first = l.raw(0);
    assert!(first.starts_with(&format!("[[{},", SCHEDULED + 10)) && first.ends_with(&format!(",1300,{}]]", mark(10))), "{first}");
    // The same period again, and after the core forgot what it did (a restart): nothing more is taken.
    n.tick(1050);
    n.schedule(Some(sch));
    n.tick(1060);
    assert_eq!(list(n, 3).raw(0), first);
    // A device can neither take one of the node's numbers nor delete a locked scheduled snapshot.
    let (c, _) = n.call(&me, 1100, &req(msg::CREATE_SNAPSHOT, 4, 1, &[(0, V::U(SCHEDULED + 5)), (1, V::U(0)), (2, V::B(b"x".to_vec()))]), &[]);
    assert_eq!(c.error, code::DENIED);
    let (d, _) = n.call(&me, 1100, &req(msg::DELETE_SNAPSHOT, 5, 1, &[(0, V::U(SCHEDULED + 10))]), &[]);
    assert_eq!((d.error, d.detail), (code::LOCKED, Some(1300)));
    // Without the time, a lock that has run out by the node's other clock still holds, and the node says why; a
    // snapshot that was never locked can go.
    NO_CLOCK.with(|c| c.set(true));
    let (d2, _) = n.call(&me, 5000, &req(msg::DELETE_SNAPSHOT, 6, 1, &[(0, V::U(SCHEDULED + 10))]), &[]);
    assert_eq!((d2.error, d2.detail), (code::NO_CLOCK, Some(1300)));
    let (c2, _) = n.call(&me, 5000, &req(msg::CREATE_SNAPSHOT, 7, 1, &[(0, V::U(3)), (1, V::U(0)), (2, V::B(b"x".to_vec()))]), &[]);
    let (d3, _) = n.call(&me, 5000, &req(msg::DELETE_SNAPSHOT, 8, 1, &[(0, V::U(3))]), &[]);
    assert_eq!((c2.error, d3.error), (0, 0), "{c2:?} {d3:?}");
    n.tick(5000);
    NO_CLOCK.with(|c| c.set(false));
    log.extend([d2, c2, d3]);
    // A new version of the object in each of the next periods.
    let mut gens = vec![];
    for (i, now) in [1100u64, 1200, 1300, 1400].into_iter().enumerate() {
        let base = 1 + i as u64;
        let a = upload(n, &me, 1, 1, base, &[chunk(2, 10 + i as u8)], format!("v{}", base + 1).as_bytes());
        assert_eq!(a.error, 0, "{a:?}");
        n.tick(now);
        let l = list(n, 10 + i as u64);
        gens.push(l.raw(0).matches(&mark(0)[..16]).count());
        log.push(l);
    }
    // Three are kept: period 10's goes when period 13's is taken (three periods old, its lock run out).
    assert_eq!(gens, [2, 3, 3, 3], "scheduled snapshots after periods 11 to 14");
    let last = list(n, 20).raw(0);
    assert!(!last.contains(&mark(10)) && !last.contains(&mark(11)) && last.contains(&mark(12)) && last.contains(&mark(14)), "{last}");
    // The owner restores period 12's: the object as it was then (the version uploaded at 1200).
    let (r, _) = n.call(&owner, 1400, &req(msg::RESTORE_SNAPSHOT, 21, 1, &[(0, V::U(SCHEDULED + 12))]), &[]);
    assert_eq!(r.error, 0, "{r:?}");
    let (g, _) = n.call(&me, 1400, &req(msg::GET_OBJECT, 22, 1, &[(0, V::U(1))]), &[]);
    assert_eq!(g.b(2), b"v3".to_vec());
    log.extend([l, c, d, r, g]);
    log
}

/// The quota of a namespace (ADR 0079 amendment 2): what it holds, what snapshots keep of it and what its
/// unfinished uploads hold stay within the limit the owner set. Deleting gives nothing back while a snapshot
/// names what was deleted; another namespace is not touched.
fn quota(n: &mut dyn Node) -> Vec<Ans> {
    let (filler, other) = (dev(1), dev(2));
    let owner = Who { device: 9, rights: ALL, volume: Volume { snapshot: true, owner: true } };
    let status = |n: &mut dyn Node, who: &Who, ns: u64, r: u64| n.call(who, 0, &req(msg::GET_STORAGE_STATUS, r, ns, &[]), &[]).0;
    let held = |a: &Ans| (a.u(4), a.u(5), a.u(6));
    let set = |n: &mut dyn Node, who: &Who, ns: u64, r: u64, blocks: u64| n.call(who, 0, &req(msg::SET_QUOTA, r, ns, &[(0, V::U(blocks))]), &[]).0;
    let mut log = vec![];
    // No limit until the owner sets one, and only the owner sets one.
    let s0 = status(n, &filler, 1, 1);
    assert_eq!(held(&s0), (0, 0, 0));
    let denied = set(n, &filler, 1, 2, 300);
    assert_eq!(denied.error, code::DENIED);
    let ok = set(n, &owner, 1, 3, 300);
    assert_eq!((ok.error, ok.u(1)), (0, 300));
    // An object of one 64-block chunk is 66 blocks with its record. Four fit under 300; the fifth does not.
    for id in 1..=4u64 {
        assert_eq!(upload(n, &filler, 1, id, 0, &[chunk(64, id as u8)], b"m").error, 0);
    }
    assert_eq!(held(&status(n, &filler, 1, 4)), (4 * 66, 0, 300));
    let fifth = upload_or_abort(n, &filler, 1, 5, &[chunk(64, 5)]);
    assert_eq!((fifth.error, fifth.detail), (code::QUOTA, Some(300)));
    assert_eq!(n.staged(), (0, 0), "the refused upload holds nothing");
    // A chunk that fits and a commit whose record does not: 264 + 35 is 299, and the record is two more.
    let tight = upload_or_abort(n, &filler, 1, 6, &[chunk(35, 6)]);
    assert_eq!((tight.error, tight.detail), (code::QUOTA, Some(300)));
    assert_eq!(upload(n, &filler, 1, 6, 0, &[chunk(34, 6)], b"m").error, 0, "264 + 34 + 2 is the limit");
    // Another namespace has no limit and is not touched; its numbers are its own.
    assert_eq!(upload(n, &other, 2, 1, 0, &[chunk(64, 9)], b"m").error, 0);
    assert_eq!(held(&status(n, &other, 2, 5)), (66, 0, 0));
    // The node's locked snapshot; then the device deletes all it wrote, and writes again: the attack of #2948.
    n.schedule(Some(Schedule { every: 100, keep: 3, lock: 300 }));
    n.tick(1000);
    for id in [1u64, 2, 3, 4, 6] {
        let (d, _) = n.call(&filler, 1000, &req(msg::DELETE_OBJECT, 100 + id, 1, &[(0, V::U(id)), (1, V::U(1))]), &[]);
        assert_eq!(d.error, 0, "{d:?}");
    }
    let emptied = status(n, &filler, 1, 6);
    assert_eq!(held(&emptied), (0, 300, 300), "nothing is live and the snapshot keeps it all");
    let again = upload_or_abort(n, &filler, 1, 20, &[chunk(2, 1)]);
    assert_eq!((again.error, again.detail), (code::QUOTA, Some(300)), "deleting gave nothing back");
    // The owner may lower the limit below what is held: nothing is removed.
    assert_eq!(set(n, &owner, 1, 7, 10).error, 0);
    assert_eq!(held(&status(n, &filler, 1, 8)), (0, 300, 10));
    assert_eq!(set(n, &owner, 1, 9, 300).error, 0);
    // Three periods on the snapshot has gone, and the walk that follows counts what is held: nothing.
    for now in [1100u64, 1200, 1300, 1400] {
        n.tick(now);
    }
    let freed = status(n, &filler, 1, 10);
    assert_eq!(held(&freed), (0, 0, 300));
    assert_eq!(upload(n, &filler, 1, 21, 0, &[chunk(64, 21)], b"m").error, 0);
    // A device's own snapshot, removed: what it held is counted as held until a walk. The upload that would be
    // refused on that count has the node walk first, once, and is taken.
    let (c, _) = n.call(&filler, 1400, &req(msg::CREATE_SNAPSHOT, 30, 1, &[(0, V::U(3)), (1, V::U(0)), (2, V::B(b"x".to_vec()))]), &[]);
    let (d, _) = n.call(&filler, 1400, &req(msg::DELETE_OBJECT, 31, 1, &[(0, V::U(21)), (1, V::U(1))]), &[]);
    let (ds, _) = n.call(&filler, 1400, &req(msg::DELETE_SNAPSHOT, 32, 1, &[(0, V::U(3))]), &[]);
    assert_eq!((c.error, d.error, ds.error), (0, 0, 0));
    assert_eq!(held(&status(n, &filler, 1, 11)), (0, 66, 300));
    // The refusals above had the node walk at time 0, and it walks for a namespace at its limit once in a
    // quarter of an hour (`RECOUNT_EVERY`). A snapshot a device removed ends that wait: the fourth upload has
    // the node walk at once, and is taken.
    // The wait is not gone altogether: one such walk a minute at most (`RECOUNT_FLOOR`), so a device that
    // takes and removes snapshots in a loop does not keep the node walking.
    assert_eq!(n.recount_wait(), hsp_core::RECOUNT_FLOOR);
    AT.with(|a| a.set(hsp_core::RECOUNT_FLOOR - 1));
    for id in 40..43u64 {
        assert_eq!(upload(n, &filler, 1, id, 0, &[chunk(64, id as u8)], b"m").error, 0);
    }
    let soon = upload_or_abort_at(n, &filler, 1, 43, &[chunk(64, 43)], hsp_core::RECOUNT_FLOOR - 1);
    assert_eq!(soon.error, code::QUOTA, "within the minute it is refused on the count as it is");
    AT.with(|a| a.set(hsp_core::RECOUNT_EVERY - 1));
    for id in 43..44u64 {
        let a = upload(n, &filler, 1, id, 0, &[chunk(64, id as u8)], b"m");
        assert_eq!(a.error, 0, "object {id}: {a:?}");
    }
    assert_eq!(n.recount_wait(), 2 * hsp_core::RECOUNT_EVERY - 1);
    // A namespace that is at its limit is refused on the count as it is: the node does not walk again so soon.
    let early = upload_or_abort(n, &filler, 1, 44, &[chunk(64, 44)]);
    assert_eq!(early.error, code::QUOTA);
    assert_eq!(n.recount_wait(), 2 * hsp_core::RECOUNT_EVERY - 1);
    assert_eq!(held(&status(n, &filler, 1, 13)), (4 * 66, 0, 300));
    // No limit again.
    assert_eq!(set(n, &owner, 1, 14, 0).error, 0);
    assert_eq!(upload(n, &filler, 1, 50, 0, &[chunk(64, 50)], b"m").error, 0);
    AT.with(|a| a.set(0));
    log.extend([s0, denied, ok, fifth, tight, emptied, again, freed, early]);
    log
}

/// The owner's snapshot schedule (ADR 0079 amendment 3): set within the ranges and above the floor, kept on
/// the volume, followed after a restart; a change of period with locked snapshots in place.
fn owner_schedule(n: &mut dyn Node) -> Vec<Ans> {
    const D: u64 = 86_400;
    const H: u64 = 3600;
    let t0 = 20_000 * D;
    let me = dev(1);
    let owner = Who { device: 9, rights: ALL, volume: Volume { snapshot: true, owner: true } };
    let status = |n: &mut dyn Node, now: u64, r: u64| n.call(&me, now, &req(msg::GET_STORAGE_STATUS, r, 1, &[]), &[]).0;
    let set = |n: &mut dyn Node, who: &Who, now: u64, r: u64, s: (u64, u64, u64)| n.call(who, now, &req(msg::SET_SCHEDULE, r, 1, &[(0, V::U(s.0)), (1, V::U(s.1)), (2, V::U(s.2))]), &[]).0;
    let sched = |a: &Ans| (a.u(7), a.u(8), a.u(9));
    let has = |a: &Ans, k: u64| a.fields.iter().any(|f| f.0 == k);
    // Every snapshot of the node's: (number, locked until, taken at).
    let listed = |n: &mut dyn Node, now: u64, r: u64| -> Vec<(u64, u64, u64)> {
        let (mut all, mut cursor) = (vec![], 0u64);
        loop {
            let l = n.call(&me, now, &req(msg::LIST_SNAPSHOTS, r, 1, &[(0, V::U(cursor))]), &[]).0;
            let text = l.raw(0);
            for e in text.trim_matches(|c| c == '[' || c == ']').split("],[").filter(|e| !e.is_empty()) {
                let f: Vec<&str> = e.split(',').collect();
                let label: Vec<u8> = (0..f[3].len()).step_by(2).map(|i| u8::from_str_radix(&f[3][i..i + 2], 16).unwrap()).collect();
                if label.len() == 16 && &label[..8] == b"hp-schd2" {
                    all.push((f[0].parse().unwrap(), f[2].parse().unwrap(), u64::from_le_bytes(label[8..].try_into().unwrap())));
                }
                cursor = f[0].parse::<u64>().unwrap() + 1;
            }
            if l.fields.iter().find(|f| f.0 == 1).is_none_or(|f| f.1 == "true") || text == "[]" {
                return all;
            }
        }
    };
    let mut log = vec![];

    // The service's schedule holds, and the status says that the owner never set one.
    n.schedule(Some(Schedule::DEFAULT));
    let s0 = status(n, t0, 1);
    assert_eq!(sched(&s0), (D, 30, 30 * D));
    assert!(!has(&s0, 10) && !has(&s0, 11) && !has(&s0, 12));
    for day in 0..5 {
        n.tick(t0 + day * D);
    }
    let daily = listed(n, t0 + 4 * D, 2);
    assert_eq!(daily.iter().map(|s| (s.1, s.2)).collect::<Vec<_>>(), (0..5).map(|d| (t0 + d * D + 30 * D, t0 + d * D)).collect::<Vec<_>>());

    // Not the owner; and what the owner may not set either. The floor: a lock of a period and seven days.
    let at = t0 + 4 * D + 100;
    assert_eq!(set(n, &me, at, 3, (D, 14, 14 * D)).error, code::DENIED);
    for (bad, why) in [
        ((0, 30, 30 * D), "off"),
        ((H, 31, 8 * D), "a period under six hours"),
        ((8 * D, 4, 30 * D), "a period over seven days"),
        ((D, 1, D), "one kept"),
        ((D, 32, 30 * D), "more kept than the numbers hold"),
        ((D, 30, 0), "no lock"),
        ((D, 30, 8 * D - 1), "a lock under the floor"),
        ((D, 31, 31 * D), "a lock over 30 days"),
        ((D, 8, 9 * D), "locked for longer than kept"),
        ((6 * H, 31, 8 * D), "more locked snapshots than numbers"),
    ] {
        let a = set(n, &owner, at, 4, bad);
        assert_eq!(a.error, code::BAD_SCHEDULE, "{why}: {a:?}");
    }
    let low = set(n, &owner, at, 4, (D, 30, 7 * D));
    assert_eq!((low.error, low.detail), (code::BAD_SCHEDULE, Some(8 * D)), "the detail is the least lock for that period");
    NO_CLOCK.with(|c| c.set(true));
    let blind = set(n, &owner, at, 5, (D, 14, 14 * D));
    NO_CLOCK.with(|c| c.set(false));
    assert_eq!(blind.error, code::NO_CLOCK);
    assert_eq!(sched(&status(n, at, 6)), (D, 30, 30 * D), "nothing refused changed anything");

    // The owner sets a snapshot every six hours, 31 kept, each locked for a period and seven days.
    let six = (6 * H, 31, 7 * D + 6 * H);
    let ok = set(n, &owner, at, 7, six);
    assert_eq!(ok.error, 0, "{ok:?}");
    let s1 = status(n, at, 8);
    assert_eq!((sched(&s1), s1.u(10), s1.u(11)), (six, at, 1));
    // The day's snapshot is this six hours' too. From the next period on there is one every six hours, under
    // the numbers the locked daily ones leave free; those keep their locks.
    let t = |i: u64| t0 + 4 * D + i * 6 * H;
    n.tick(at + 1);
    assert_eq!(listed(n, at + 1, 9).len(), 5);
    for i in 1..=27 {
        n.tick(t(i));
        assert!(!n.snapshot_skipped(), "period {i}");
    }
    let full = listed(n, t(27), 10);
    assert_eq!(full.len(), 32);
    assert!(daily.iter().all(|d| full.contains(d)), "the daily snapshots and their locks are as they were");
    assert!((1..=27).all(|i| full.iter().any(|s| (s.1, s.2) == (t(i) + six.2, t(i)))), "{full:?}");
    // Every number is held by a locked snapshot: four periods go without, and the status says so. The newest
    // snapshot is then at most a day old, locked for more than six days still.
    for i in 28..=31 {
        n.tick(t(i));
        assert!(n.snapshot_skipped(), "period {i}");
    }
    let s2 = status(n, t(31), 11);
    assert_eq!(s2.u(12), 1);
    assert_eq!(listed(n, t(31), 12), full);
    // The first of the six-hourly ones is 31 periods old and its lock has run out: it goes, and the period has
    // its snapshot again.
    n.tick(t(32));
    assert!(!n.snapshot_skipped());
    let turned = listed(n, t(32), 13);
    assert!(turned.len() == 32 && !turned.iter().any(|s| s.2 == t(1)) && turned.iter().any(|s| s.2 == t(32)), "{turned:?}");
    assert!(!has(&status(n, t(32), 14), 12));

    // A restart: the service gives its default again, and the node follows the owner's.
    n.restart();
    n.schedule(Some(Schedule::DEFAULT));
    assert_eq!(sched(&status(n, t(32) + 1, 15)), six, "read from the volume before the first tick");
    n.tick(t(33));
    let after = listed(n, t(33), 16);
    assert!(after.iter().any(|s| (s.1, s.2) == (t(33) + six.2, t(33))) && !after.iter().any(|s| s.2 == t(2)), "{after:?}");

    // Back to a longer period: one a week, 26 kept, locked for 30 days. Nothing taken before is touched, and
    // this week has its snapshot already.
    let week = (7 * D, 26, 30 * D);
    let w = set(n, &owner, t(33) + 10, 17, week);
    assert_eq!(w.error, 0, "{w:?}");
    let s3 = status(n, t(33) + 10, 18);
    assert_eq!((sched(&s3), s3.u(10), s3.u(11)), (week, t(33) + 10, 2));
    n.tick(t(34));
    assert_eq!(listed(n, t(34), 19), after);

    // The reclaim walk is once a day whatever the period. A device's snapshot is removed; what it held of a
    // deleted object stays counted through the same day's ticks, and is counted off by the next day's walk,
    // with no new period and no write at a limit.
    let day = t(34) + D - (t(34) % D);
    assert_eq!(upload(n, &me, 1, 5, 0, &[chunk(8, 5)], b"m").error, 0);
    let (c, _) = n.call(&me, t(34) + 60, &req(msg::CREATE_SNAPSHOT, 30, 1, &[(0, V::U(3)), (1, V::U(0)), (2, V::B(b"x".to_vec()))]), &[]);
    let (d, _) = n.call(&me, t(34) + 60, &req(msg::DELETE_OBJECT, 31, 1, &[(0, V::U(5)), (1, V::U(1))]), &[]);
    let (ds, _) = n.call(&me, t(34) + 60, &req(msg::DELETE_SNAPSHOT, 32, 1, &[(0, V::U(3))]), &[]);
    assert_eq!((c.error, d.error, ds.error), (0, 0, 0));
    assert_eq!(status(n, t(34) + 60, 33).u(5), 10);
    n.tick(day - 1);
    assert_eq!(status(n, day - 1, 34).u(5), 10, "no second walk in a day");
    n.tick(day + H);
    let walked = status(n, day + H, 35);
    assert_eq!(walked.u(5), 0, "the next day's walk");
    log.extend([s0, low, blind, ok, s1, s2, w, s3, walked]);
    log
}

#[test]
fn the_owner_sets_the_snapshot_schedule_above_a_floor_and_a_change_of_period_keeps_every_lock() {
    let a = owner_schedule(&mut direct());
    let b = owner_schedule(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

#[test]
fn a_namespace_at_its_limit_is_refused_whatever_it_deletes_and_the_others_are_not() {
    let a = quota(&mut direct());
    let b = quota(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

#[test]
fn the_node_takes_its_own_snapshots_on_a_schedule_and_removes_expired_ones() {
    let a = scheduled(&mut direct());
    let b = scheduled(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// An upload as a careful client makes it: one that fails part-way gives its transfer up.
fn upload_or_abort(n: &mut dyn Node, who: &Who, ns: u64, id: u64, chunks: &[Vec<u8>]) -> Ans {
    upload_or_abort_at(n, who, ns, id, chunks, 0)
}

/// [`upload_or_abort`] at the node's time `now`.
fn upload_or_abort_at(n: &mut dyn Node, who: &Who, ns: u64, id: u64, chunks: &[Vec<u8>], now: u64) -> Ans {
    let (a, _) = n.call(who, now, &req(msg::BEGIN_PUT, 1, ns, &[(0, V::U(id)), (1, V::U(chunks.len() as u64)), (2, V::U(0))]), &[]);
    if a.error != 0 {
        return a;
    }
    let (t, token) = (a.u(0), a.b(1));
    let abort = |n: &mut dyn Node, why: Ans| {
        let (x, _) = n.call(who, 0, &req(msg::ABORT_TRANSFER, 5, ns, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
        assert_eq!(x.error, 0, "{x:?}");
        why
    };
    for (i, c) in chunks.iter().enumerate() {
        let (p, _) = n.call(who, 0, &req(msg::PUT_CHUNK, 2, ns, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(i as u64))]), c);
        if p.error != 0 {
            return abort(n, p);
        }
    }
    let hashes: Vec<[u8; 32]> = chunks.iter().map(|c| sha(c)).collect();
    let c = commit(n, who, ns, t, &token, id, 0, &hashes, b"m");
    if c.error != 0 {
        return abort(n, c);
    }
    c
}

/// A transfer given up: its place is free at once and its chunks' space comes back; asked again, the answer is the
/// same; only its own device, with its token, can give it up.
fn aborted(n: &mut dyn Node) -> Vec<Ans> {
    let (me, other) = (dev(1), dev(2));
    let status = |n: &mut dyn Node, r: u64| n.call(&me, 0, &req(msg::GET_STORAGE_STATUS, r, 1, &[]), &[]).0;
    let before = status(n, 90).u(2);
    let (b, _) = n.call(&me, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(7)), (1, V::U(3)), (2, V::U(0))]), &[]);
    let (t, token) = (b.u(0), b.b(1));
    for i in 0..2u64 {
        let (p, _) = n.call(&me, 0, &req(msg::PUT_CHUNK, 2 + i, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(i))]), &chunk(64, i as u8));
        assert_eq!(p.error, 0);
    }
    assert!(status(n, 91).u(2) >= before + 128);
    let abort = |n: &mut dyn Node, who: &Who, r: u64, token: &[u8]| n.call(who, 0, &req(msg::ABORT_TRANSFER, r, 1, &[(0, V::U(t)), (1, V::B(token.to_vec()))]), &[]).0;
    // A wrong token is refused. Another device has no such transfer: it is told so by an empty answer, and the
    // transfer is still there.
    let wrong = abort(n, &me, 10, &[0u8; 16]);
    let theirs = abort(n, &other, 11, &token);
    assert_eq!((wrong.error, theirs.error), (code::BAD_TRANSFER, 0));
    let (still, _) = n.call(&me, 0, &req(msg::RESUME_TRANSFER, 12, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
    assert_eq!(still.error, 0, "{still:?}");
    // Given up: the transfer is gone, and so it is when asked again.
    let (gone, again) = (abort(n, &me, 13, &token), abort(n, &me, 14, &token));
    assert_eq!((gone.error, again.error), (0, 0), "{gone:?}");
    let (r, _) = n.call(&me, 0, &req(msg::RESUME_TRANSFER, 15, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
    let (p, _) = n.call(&me, 0, &req(msg::PUT_CHUNK, 16, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(2))]), &chunk(64, 2));
    assert_eq!((r.error, p.error), (code::BAD_TRANSFER, code::BAD_TRANSFER));
    // Its chunks' space comes back once the ring has moved on: small uploads make the commits, and the volume
    // then takes far more than it could with the 128 blocks held.
    let mut log = vec![b, wrong, theirs, still, gone, again, r, p];
    for id in 20..32u64 {
        log.push(upload(n, &me, 1, id, 0, &[chunk(1, id as u8)], b"m"));
    }
    let mut stored = 0;
    while upload_or_abort(n, &me, 1, 100 + stored, &[chunk(64, stored as u8)]).error == 0 {
        stored += 1;
    }
    // The volume holds 91 such objects when nothing else is on it (the full-volume test).
    assert!(stored >= 85, "{stored}");
    log
}

#[test]
fn a_transfer_given_up_frees_its_place_and_its_space() {
    let a = aborted(&mut direct());
    let b = aborted(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// A measurement, not a check: how much of a volume holds data when it answers FULL, first filled and then after
/// rounds of deleting a tenth of the objects and filling again. Sizes are a photo library's in small: most objects
/// one chunk of 0.5 to 4 MiB, some of several 4 MiB chunks. `RECLAIM_EVERY` uploads a reclaim runs (0: only the
/// one a full volume makes itself).
///
/// `cargo test --release --test core measure_fill -- --ignored --nocapture`
#[test]
#[ignore = "a measurement"]
fn measure_fill_under_churn() {
    let blocks: usize = std::env::var("BLOCKS").ok().and_then(|v| v.parse().ok()).unwrap_or(262_144);
    let every: u64 = std::env::var("RECLAIM_EVERY").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let mut n = direct_of(blocks);
    let me = dev(1);
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut rnd = move |m: u64| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) % m
    };
    let mut live: Vec<(u64, u64)> = vec![]; // (id, data blocks)
    let (mut next, mut uploads) = (1u64, 0u64);
    for round in 0..=10 {
        if round > 0 {
            for _ in 0..live.len() / 10 {
                let (id, _) = live.swap_remove(rnd(live.len() as u64) as usize);
                let (d, _) = n.call(&me, 0, &req(msg::DELETE_OBJECT, 1, 1, &[(0, V::U(id)), (1, V::U(1))]), &[]);
                assert_eq!(d.error, 0, "{d:?}");
            }
        }
        // Fill until three uploads in a row find no room (a large one may fail where a small one fits).
        let mut misses = 0;
        while misses < 3 {
            let chunks: Vec<Vec<u8>> = match rnd(10) {
                0 => (0..1 + rnd(4)).map(|i| chunk(1024, (next + i) as u8)).collect(),
                _ => vec![chunk(128 + rnd(897) as usize, next as u8)],
            };
            let size: u64 = chunks.iter().map(|c| (c.len() / BLOCK) as u64).sum();
            let a = upload_or_abort(&mut n, &me, 1, next, &chunks);
            match a.error {
                0 => {
                    live.push((next, size));
                    misses = 0;
                }
                code::FULL => misses += 1,
                e => panic!("{e}"),
            }
            next += 1;
            uploads += 1;
            if every > 0 && uploads % every == 0 {
                n.fs.reclaim().unwrap();
            }
        }
        let data: u64 = live.iter().map(|(_, b)| b).sum();
        n.fs.reclaim().unwrap();
        let used = (hpsf::root::RING..blocks as u64).filter(|b| n.fs.space().used(*b)).count() as u64;
        let (mut run, mut longest) = (0u64, 0u64);
        for b in hpsf::root::RING..blocks as u64 {
            run = if n.fs.space().used(b) { 0 } else { run + 1 };
            longest = longest.max(run);
        }
        println!(
            "round {round:2}: {} objects, data {:.1}% of the volume, used after a reclaim {:.1}%, longest free run {longest} blocks",
            live.len(),
            data as f64 * 100.0 / blocks as f64,
            used as f64 * 100.0 / blocks as f64
        );
    }
}

/// A chunk in parts, for a link or a buffer smaller than the chunk (the kernel's service takes 16 blocks): a
/// 1,024-block chunk goes up 16 blocks at a time and comes down the same way, the same bytes and the same hash as
/// sent whole; parts out of order are refused with the offset the node takes next.
fn in_parts(n: &mut dyn Node) -> Vec<Ans> {
    let me = dev(1);
    let (big, small) = (chunk(1024, 5), chunk(40, 6));
    const PART: usize = 16;
    let mut log = vec![];
    let (b, _) = n.call(&me, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(9)), (1, V::U(2)), (2, V::U(0))]), &[]);
    let (t, token) = (b.u(0), b.b(1));
    let put = |n: &mut dyn Node, r: u64, index: u64, of: u64, at: u64, data: &[u8]| {
        n.call(&me, 0, &req(msg::PUT_CHUNK, r, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(index)), (3, V::U(of)), (4, V::U(at))]), data).0
    };
    let part = |c: &[u8], at: usize, blocks: usize| c[at * BLOCK..(at + blocks) * BLOCK].to_vec();
    // A part that is not the first, with nothing begun: refused, begin at 0.
    let early = put(n, 2, 0, 1024, 16, &part(&big, 16, PART));
    assert_eq!((early.error, early.detail), (code::OUT_OF_ORDER, Some(0)));
    // The first three parts; each answer says where the chunk is.
    for k in 0..3 {
        let a = put(n, 10 + k as u64, 0, 1024, (k * PART) as u64, &part(&big, k * PART, PART));
        assert_eq!((a.error, a.u(2)), (0, ((k + 1) * PART) as u64), "{a:?}");
    }
    // The third sent again (its answer was lost): the same answer. One that skips ahead: refused, with the offset.
    let again = put(n, 20, 0, 1024, 32, &part(&big, 32, PART));
    let skip = put(n, 21, 0, 1024, 64, &part(&big, 64, PART));
    assert_eq!((again.error, again.u(2)), (0, 48));
    assert_eq!((skip.error, skip.detail), (code::OUT_OF_ORDER, Some(48)));
    // A part that would pass the chunk's end, and a chunk longer than the engine's largest: too large.
    let over = put(n, 22, 0, 1024, 1020, &part(&big, 0, PART));
    let huge = put(n, 23, 0, 1025, 0, &part(&big, 0, PART));
    assert_eq!((over.error, huge.error), (code::TOO_LARGE, code::TOO_LARGE));
    // Not staged until its last part: a resume still lists it missing.
    let (r, _) = n.call(&me, 0, &req(msg::RESUME_TRANSFER, 24, 1, &[(0, V::U(t)), (1, V::B(token.clone()))]), &[]);
    assert_eq!(r.raw(0), "[[0,2]]");
    // Begun again from the start (the client lost its place), now to the end, in parts of unequal size.
    let mut at = 0;
    let mut last = None;
    for (k, blocks) in [16usize, 1, 15, 16].into_iter().cycle().enumerate() {
        if at == 1024 {
            break;
        }
        let blocks = blocks.min(1024 - at);
        let a = put(n, 100 + k as u64, 0, 1024, at as u64, &part(&big, at, blocks));
        assert_eq!(a.error, 0, "{a:?} at {at}");
        at += blocks;
        last = Some((a, at - blocks, blocks));
    }
    let (done, last_at, last_blocks) = last.unwrap();
    assert_eq!(done.b(1), sha(&big).to_vec(), "the last part answers the chunk's hash");
    // The last part sent again: the hash again.
    let resent = put(n, 300, 0, 1024, last_at as u64, &part(&big, last_at, last_blocks));
    assert_eq!((resent.error, resent.b(1)), (0, sha(&big).to_vec()));
    // The second chunk whole, as before; then the commit.
    let (p, _) = n.call(&me, 0, &req(msg::PUT_CHUNK, 301, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(1))]), &small);
    assert_eq!(p.error, 0);
    let c = commit(n, &me, 1, t, &token, 9, 0, &[sha(&big), sha(&small)], b"m9");
    assert_eq!(c.error, 0, "{c:?}");
    // Read back in parts of 16 blocks: the same bytes; each answer carries the chunk's hash and length.
    let mut back = vec![];
    while back.len() < big.len() {
        let at = (back.len() / BLOCK) as u64;
        let (g, d) = n.call(&me, 0, &req(msg::GET_OBJECT, 400 + at, 1, &[(0, V::U(9)), (1, V::U(0)), (2, V::U(at)), (3, V::U(PART as u64))]), &[]);
        assert_eq!((g.error, g.b(2), g.u(3), g.u(4), d.len()), (0, sha(&big).to_vec(), 1024, at, PART * BLOCK), "{g:?}");
        back.extend(d);
    }
    assert!(back == big, "the chunk read in parts is the chunk sent in parts");
    // Whole, it is the same chunk; a part asked past the end of a chunk is refused; a part longer than what is
    // left is cut to what is left.
    let (whole, d) = n.call(&me, 0, &req(msg::GET_OBJECT, 500, 1, &[(0, V::U(9)), (1, V::U(0))]), &[]);
    assert!(whole.error == 0 && d == big);
    let (past, _) = n.call(&me, 0, &req(msg::GET_OBJECT, 501, 1, &[(0, V::U(9)), (1, V::U(1)), (2, V::U(40))]), &[]);
    let (tail, d) = n.call(&me, 0, &req(msg::GET_OBJECT, 502, 1, &[(0, V::U(9)), (1, V::U(1)), (2, V::U(30)), (3, V::U(64))]), &[]);
    assert_eq!((past.error, tail.error, d.len()), (code::BAD_MESSAGE, 0, 10 * BLOCK));
    assert!(d == small[30 * BLOCK..]);
    log.extend([b, early, again, skip, over, huge, r, done, resent, p, c, whole, past, tail]);
    log
}

#[test]
fn a_chunk_goes_up_and_comes_down_in_parts() {
    let a = in_parts(&mut direct());
    let b = in_parts(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// A node on the heap, carried to the one thread that uses it.
struct Carry(Box<Looped>);
// SAFETY: the node is moved to one thread and never touched by another.
unsafe impl Send for Carry {}

/// Run one of the scripts through the event loop on a thread whose stack is `kb` KiB. The node is made outside
/// it: making one (format, mount, the `Core` returned by value) is the service's start-up, on a shallow stack.
/// A stack too small ends the process: that is the failure.
fn on_a_stack_of(kb: usize, which: &'static str) {
    let carry = Carry(Box::new(looped()));
    std::thread::Builder::new()
        .stack_size(kb << 10)
        .spawn(move || {
            let carry = carry;
            let mut n = carry.0;
            let n = &mut *n;
            match which {
                "parts" => drop(in_parts(n)),
                "lists" => drop(lists_in_a_datagram(n)),
                "schedule" => drop(scheduled(n)),
                "verify" => drop(verify(n)),
                "full" => drop(full_volume(n)),
                "snapshots" => drop(snapshots(n)),
                "abort" => drop(aborted(n)),
                "quota" => drop(quota(n)),
                "owner" => drop(owner_schedule(n)),
                _ => drop(script(n)),
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

/// The stack the command core and the engine under it need, kept under a bound: the kernel's storage service
/// runs them on a stack of its own (64 KiB when #2369 overflowed it, with the service's own frames on top).
/// Every script runs through the event loop on a 32 KiB stack; measured, each passes on 20 KiB and the two
/// deepest needed 36 KiB before the list pages and a build's blocks came off the stack. This is the host's
/// build, not the kernel's: the bound there is the kernel's to measure. Release builds only: a debug build keeps
/// every temporary on the stack and says nothing about the service.
///
/// aarch64 only. The figures above are aarch64's (the CM5's architecture); on CI's x86-64 host the same scripts
/// overflow 32 KiB (#2376's own g1 run) and pass on 40 (`the_stack_each_script_needs_is_found`, 2026-12-24).
#[test]
#[cfg(all(not(debug_assertions), target_arch = "aarch64"))]
fn the_core_runs_on_a_small_stack() {
    for which in ["data", "parts", "lists", "schedule", "verify", "full", "snapshots", "abort", "quota", "owner"] {
        on_a_stack_of(32, which);
    }
    // The `Core` itself is the caller's to place (a static in the service); it is returned by value once.
    let size = std::mem::size_of::<Core<'static>>();
    assert!(size <= 16 << 10, "the Core is {size} bytes");
}

/// A measurement: the smallest stack a script passes on, found from outside (too small ends the process):
/// `for k in 12 16 20 24 28 32; do STACK_KB=$k SCRIPT=parts cargo test --release --test core measure_the_stack -- --ignored; done`
#[test]
#[ignore = "a measurement"]
fn measure_the_stack_the_core_needs() {
    let kb: usize = std::env::var("STACK_KB").ok().and_then(|v| v.parse().ok()).unwrap_or(64);
    let which: &'static str = Box::leak(std::env::var("SCRIPT").unwrap_or_default().into_boxed_str());
    on_a_stack_of(kb, which);
    println!("the Core is {} bytes", std::mem::size_of::<Core<'static>>());
}

/// The smallest stack each script passes on, found by this test itself on whatever architecture it runs: the
/// measurement above as a child process (a stack too small ends that process, not this one), over a ladder
/// of sizes. The figures go to the real standard error, which the test harness does not hold back, so a CI
/// run on x86-64 shows what x86-64 needs. Release builds only, as above.
///
/// Measured (2026-12-24): aarch64 20 KiB (an M5 Pro), x86-64 40 KiB (CI's host, #2793's g1 run), the same for
/// every script on each, so the figure is the path they share (the event loop and one command), not what
/// one script does. The bounds are one step of margin above: 32 KiB on aarch64, 48 KiB on x86-64. Any other
/// architecture has 128 KiB until its figure is read from a run and written here. These are the host's
/// builds; the kernel's service measures its own.
#[test]
#[cfg(not(debug_assertions))]
fn the_stack_each_script_needs_is_found() {
    use std::io::Write;
    const LADDER: [usize; 12] = [16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 128];
    let bound = if cfg!(target_arch = "aarch64") {
        32
    } else if cfg!(target_arch = "x86_64") {
        48
    } else {
        128
    };
    let exe = std::env::current_exe().unwrap();
    let passes = |kb: usize, which: &str| {
        let mut c = std::process::Command::new(&exe);
        c.args(["measure_the_stack_the_core_needs", "--exact", "--ignored", "--test-threads", "1"]);
        c.env("STACK_KB", kb.to_string()).env("SCRIPT", which);
        c.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
        c.status().is_ok_and(|s| s.success())
    };
    let mut line = format!("STACK {}:", std::env::consts::ARCH);
    let mut worst = 0;
    for which in ["data", "parts", "lists", "schedule", "verify", "full", "snapshots", "abort", "quota", "owner"] {
        let need = LADDER.into_iter().find(|kb| passes(*kb, which));
        line.push_str(&format!(" {which} {}", need.map_or("more than 128".into(), |k| k.to_string())));
        worst = worst.max(need.unwrap_or(usize::MAX));
    }
    let _ = writeln!(std::io::stderr(), "{line} (KiB, the smallest of {LADDER:?} that passes)");
    assert!(worst <= bound, "{line}: more than {bound} KiB");
}

/// A core in a static, started in place: nothing before the start, the data script after it, and a second start
/// makes it new again.
#[test]
fn a_core_is_started_in_place() {
    struct InPlace(Direct);
    impl Node for InPlace {
        fn call(&mut self, who: &Who, now: u64, msg: &[u8], data: &[u8]) -> (Ans, Vec<u8>) {
            self.0.call(who, now, msg, data)
        }
        fn tick(&mut self, now: u64) {
            self.0.tick(now)
        }
        fn damage(&mut self, block: &[u8]) {
            self.0.damage(block)
        }
        fn staged(&self) -> (usize, u64) {
            self.0.staged()
        }
        fn recount_wait(&self) -> u64 {
            self.0.recount_wait()
        }
        fn restart(&mut self) {
            self.0.restart()
        }
        fn snapshot_skipped(&self) -> bool {
            self.0.snapshot_skipped()
        }
        fn schedule(&mut self, s: Option<Schedule>) {
            self.0.schedule(s)
        }
    }
    const IDLE: Core<'static> = Core::idle();
    let mut n = InPlace(direct());
    n.0.core = IDLE;
    // Not started: unavailable, with the request's type and number; a tick does nothing.
    let a = n.call(&dev(1), 0, &req(msg::GET_STORAGE_STATUS, 5, 1, &[]), &[]).0;
    assert_eq!(a.error, code::UNAVAILABLE);
    n.tick(0);
    let fresh = || Box::leak(vec![[0u8; 32]; 1900].into_boxed_slice());
    n.0.core.start([7; 32], fresh());
    let log = script(&mut n);
    assert_eq!(format!("{log:?}"), format!("{:?}", script(&mut direct())), "as a core made by new");
    // Started again with a transfer open: the transfer is gone, as after a restart.
    let b = n.call(&dev(1), 0, &req(msg::BEGIN_PUT, 900, 1, &[(0, V::U(500)), (1, V::U(1)), (2, V::U(0))]), &[]).0;
    assert_eq!(b.error, 0);
    n.0.core.start([7; 32], fresh());
    let r = n.call(&dev(1), 0, &req(msg::RESUME_TRANSFER, 901, 1, &[(0, V::U(b.u(0))), (1, V::B(b.b(1)))]), &[]).0;
    assert_eq!(r.error, code::BAD_TRANSFER);
}

impl Looped {
    /// As [`Node::call`], but from the `fail`-th block the engine misses in this call on, the device does not
    /// answer (a metadata block has two copies, so one lost read is not seen; a device that is away is).
    /// Returns the answer and how many blocks the call missed.
    fn call_with_a_read_lost(&mut self, who: &Who, msg: &[u8], fail: usize) -> (Ans, usize) {
        let (mut out, mut data_out) = (vec![0u8; 65_536], vec![0u8; 4 << 20]);
        let mut misses = 0;
        let r = loop {
            match self.core.handle(&mut self.fs, who, 0, msg, &[], &mut out, &mut data_out) {
                Ok(r) => break r,
                Err(Wait) => {
                    let cache = self.fs.dev_mut();
                    while let Some(q) = cache.next_request() {
                        match q {
                            Request::Write(n, d) => {
                                let d = *d;
                                self.disk.write(n, &d).unwrap()
                            }
                            Request::Flush(_) => self.disk.flush().unwrap(),
                        }
                        cache.done();
                    }
                    let missing: Vec<u64> = cache.missing().iter().copied().filter(|m| *m != u64::MAX).collect();
                    for n in missing {
                        if misses >= fail {
                            cache.fail(n, hpsf::IoError::Unavailable);
                        } else {
                            let mut b = [0u8; BLOCK];
                            self.disk.read(n, &mut b).unwrap();
                            cache.fill(n, &b);
                        }
                        misses += 1;
                    }
                }
            }
        };
        self.serve();
        (parse(&out[..r.len]), misses)
    }

    /// The generation of object `id` of namespace 1 as a node finds it after losing power now (0: none).
    fn on_disk(&mut self, id: u64) -> u64 {
        self.serve();
        let bitmap = Box::leak(vec![0u64; hpsf::Space::words(DISK as u64)].into_boxed_slice());
        let node = Box::leak(Box::new([0u8; BLOCK]));
        let mut fs = Fs::mount(self.disk.clone(), bitmap, node).unwrap();
        fs.object((1 << 32) | id).unwrap().map_or(0, |i| i.generation)
    }
}

/// [`looped`], with the allocation map and the ledger kept on disk: every commit then reads map blocks, so a
/// device that is away can refuse the commit itself and not only the step before it.
fn looped_with_a_map() -> Looped {
    let mut l = looped();
    let events = Box::leak(vec![hpsf::ledger::Event::default(); 2048].into_boxed_slice());
    let dead = Box::leak(vec![hpsf::ledger::Dead::default(); 1024].into_boxed_slice());
    let scratch = Box::leak(Box::new([[0u8; BLOCK]; 3]));
    let leaves = Box::leak(vec![0u64; hpsf::map::words(DISK as u64)].into_boxed_slice());
    let bufs = Box::leak(vec![[0u8; BLOCK]; hpsf::map::buffers(DISK as u64)].into_boxed_slice());
    l.fs.keep_ledger(events, dead, scratch);
    l.fs.keep_map(leaves, bufs).unwrap();
    l
}

/// A read the device did not answer for, at every place in a delete and in a commit: the command is refused
/// `UNAVAILABLE`, the client sends it again, and what it is then told is what the disk holds.
#[test]
fn a_command_refused_half_way_and_sent_again_answers_what_the_disk_holds() {
    refused_and_sent_again(looped);
}

/// The same with the map kept on disk, where the engine's commit reads and so can be the step refused.
#[test]
fn with_a_map_on_disk_a_command_refused_in_its_commit_answers_what_the_disk_holds() {
    refused_and_sent_again(looped_with_a_map);
}

fn refused_and_sent_again(looped: fn() -> Looped) {
    let who = dev(1);
    // A delete.
    let mut refused = 0;
    for fail in 0.. {
        let mut l = looped();
        for id in 1..=12 {
            assert_eq!(upload(&mut l, &who, 1, id, 0, &[chunk(2, id as u8)], b"m").error, 0);
        }
        l.serve();
        l.fs.dev_mut().forget();
        let del = req(msg::DELETE_OBJECT, 9, 1, &[(0, V::U(5)), (1, V::U(1))]);
        let (a, misses) = l.call_with_a_read_lost(&who, &del, fail);
        if fail >= misses {
            assert!(refused > 0, "no read was lost in any run: the test shows nothing");
            break;
        }
        if a.error != 0 {
            assert_eq!(a.error, code::UNAVAILABLE, "lost read {fail}");
            refused += 1;
            let (again, _) = l.call_with_a_read_lost(&who, &del, usize::MAX);
            assert_eq!(again.error, 0, "lost read {fail}: sent again");
        }
        assert_eq!(l.on_disk(5), 0, "lost read {fail}: the delete was answered and the disk still has the object");
    }
    // A commit.
    let mut refused = 0;
    for fail in 0.. {
        let mut l = looped();
        for id in 1..=12 {
            assert_eq!(upload(&mut l, &who, 1, id, 0, &[chunk(2, id as u8)], b"m").error, 0);
        }
        let c = chunk(2, 77);
        let (a, _) = l.call(&who, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(5)), (1, V::U(1)), (2, V::U(1))]), &[]);
        let (t, token) = (a.u(0), a.b(1));
        assert_eq!(l.call(&who, 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(0))]), &c).0.error, 0);
        l.serve();
        l.fs.dev_mut().forget();
        let commit = req(msg::COMMIT_OBJECT, 3, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::Hashes(vec![sha(&c)])), (3, V::B(b"n".to_vec())), (4, V::U(5)), (5, V::U(1))]);
        let (a, misses) = l.call_with_a_read_lost(&who, &commit, fail);
        if fail >= misses {
            assert!(refused > 0, "no read was lost in any run: the test shows nothing");
            break;
        }
        let a = if a.error != 0 {
            assert_eq!(a.error, code::UNAVAILABLE, "lost read {fail}");
            refused += 1;
            l.call_with_a_read_lost(&who, &commit, usize::MAX).0
        } else {
            a
        };
        assert_eq!((a.error, a.u(1)), (0, 2), "lost read {fail}: the commit sent again");
        assert_eq!(l.on_disk(5), 2, "lost read {fail}: the commit was answered and the disk has the old object");
    }
}

/// What a command leaves when its commit is refused before it reaches the device: the change in memory only.
/// (The engine's commit reads nothing in these stores, so no lost read reaches it; the state is made here by
/// taking the engine's step and leaving the commit out.) Sent again, the command commits before it answers.
#[test]
fn a_change_whose_commit_was_refused_is_committed_before_it_is_answered() {
    let who = dev(1);
    let id = (1u64 << 32) | 5;
    // The generation of object 5 as a node finds it after losing power now (0: none).
    let on_disk = |d: &mut Direct| {
        let bitmap = Box::leak(vec![0u64; hpsf::Space::words(DISK as u64)].into_boxed_slice());
        let node = Box::leak(Box::new([0u8; BLOCK]));
        let mut fs = Fs::mount(Ram { blocks: d.fs.dev_mut().blocks.clone() }, bitmap, node).unwrap();
        fs.object(id).unwrap().map_or(0, |i| i.generation)
    };
    let del = req(msg::DELETE_OBJECT, 9, 1, &[(0, V::U(5)), (1, V::U(1))]);

    // A delete: gone in memory, there on the disk. Sent again, it is gone on the disk when it is answered.
    let mut d = direct();
    assert_eq!(upload(&mut d, &who, 1, 5, 0, &[chunk(2, 1)], b"m").error, 0);
    d.fs.delete_object(id).unwrap();
    assert_eq!(on_disk(&mut d), 1);
    assert_eq!(d.call(&who, 0, &del, &[]).0.error, 0);
    assert_eq!(on_disk(&mut d), 0, "the delete was answered and the disk still has the object");

    // A commit: built in memory as generation 2, generation 1 on the disk.
    let built = |d: &mut Direct| {
        assert_eq!(upload(d, &who, 1, 5, 0, &[chunk(2, 1)], b"m").error, 0);
        let c = chunk(2, 77);
        let (a, _) = d.call(&who, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(5)), (1, V::U(1)), (2, V::U(1))]), &[]);
        let (t, token) = (a.u(0), a.b(1));
        assert_eq!(d.call(&who, 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(t)), (1, V::B(token.clone())), (2, V::U(0))]), &c).0.error, 0);
        while d.fs.commit_object_step(id, t as u32, &[sha(&c)], b"n").unwrap().is_none() {}
        (t, token, sha(&c))
    };
    // Sent again while the node has the transfer: not a conflict with itself.
    let mut d = direct();
    let (t, token, h) = built(&mut d);
    assert_eq!(on_disk(&mut d), 1);
    let a = commit(&mut d, &who, 1, t, &token, 5, 1, &[h], b"n");
    assert_eq!((a.error, a.u(1)), (0, 2));
    assert_eq!(on_disk(&mut d), 2, "the commit was answered and the disk has the old object");
    // And again, the answer lost: the same.
    let again = commit(&mut d, &who, 1, t, &token, 5, 1, &[h], b"n");
    assert_eq!((again.error, again.u(1), again.u(3)), (0, 2, a.u(3)));
    // Another manifest over the same base is a conflict, as before.
    let mut d = direct();
    let (t, token, h) = built(&mut d);
    let a = commit(&mut d, &who, 1, t, &token, 5, 1, &[h], b"other");
    assert_eq!((a.error, a.detail), (code::CONFLICT, Some(2)));

    // Sent again after the node forgot the transfer (it went idle): committed before it is answered.
    let mut d = direct();
    let (t, token, h) = built(&mut d);
    d.tick(1000);
    assert_eq!(on_disk(&mut d), 1);
    let a = commit(&mut d, &who, 1, t, &token, 5, 1, &[h], b"n");
    assert_eq!((a.error, a.u(1)), (0, 2));
    assert_eq!(on_disk(&mut d), 2);
}

/// A namespace with no limit (the default). A device with the right to write can fill the volume, the node sees
/// which device did (`Core::mass_write`), and what it wrote before a locked snapshot stays held after it is
/// deleted. With a limit: `a_namespace_at_its_limit_is_refused_whatever_it_deletes_and_the_others_are_not`.
#[test]
fn a_device_that_fills_the_volume_is_seen_and_a_locked_snapshot_keeps_what_it_wrote() {
    let mut n = direct();
    let (filler, other) = (dev(1), dev(2));
    assert_eq!(n.core.mass_write(0, 1), None);
    assert_eq!(upload(&mut n, &other, 2, 500, 0, &[chunk(2, 1)], b"small").error, 0);
    assert_eq!(n.core.mass_write(0, 2).map(|a| (a.device, a.blocks, a.created)), Some((2, 2, 1)));
    assert_eq!(n.core.mass_write(0, 3), None);
    // Sixty objects of 64 blocks: 3,840 blocks, near half the volume.
    for id in 1..=60u64 {
        assert_eq!(upload(&mut n, &filler, 1, id, 0, &[chunk(64, id as u8)], b"m").error, 0);
    }
    // An upload that is not committed is not counted here (`staged` has it).
    let (a, _) = n.call(&filler, 0, &req(msg::BEGIN_PUT, 1, 1, &[(0, V::U(900)), (1, V::U(1)), (2, V::U(0))]), &[]);
    n.call(&filler, 0, &req(msg::PUT_CHUNK, 2, 1, &[(0, V::U(a.u(0))), (1, V::B(a.b(1))), (2, V::U(0))]), &chunk(64, 0));
    n.call(&filler, 0, &req(msg::ABORT_TRANSFER, 3, 1, &[(0, V::U(a.u(0))), (1, V::B(a.b(1)))]), &[]);
    let seen = n.core.mass_write(0, 1).expect("the device that wrote the most");
    assert_eq!((seen.device, seen.blocks, seen.created, seen.replaced), (1, 60 * 64, 60, 0));
    assert_eq!(n.core.mass_write(0, 60 * 64 + 1), None);
    assert_eq!(n.core.mass_write(3600, 1), None, "the next hour begins at nothing");

    // The node's scheduled snapshot, locked. Then the device deletes everything it wrote.
    n.schedule(Some(Schedule { every: 100, keep: 3, lock: 10_000 }));
    n.tick(1000);
    for id in 1..=60u64 {
        let (d, _) = n.call(&filler, 1000, &req(msg::DELETE_OBJECT, 100 + id, 1, &[(0, V::U(id)), (1, V::U(1))]), &[]);
        assert_eq!(d.error, 0, "{d:?}");
    }
    assert_eq!(n.core.mass_write(1000, 1).map(|a| a.blocks), Some(60 * 64), "deleting takes nothing off the count");
    // The other device now has what was left, not the volume: the deleted blocks are the snapshot's.
    let mut stored = 0u64;
    let full = loop {
        let a = upload(&mut n, &other, 2, 1000 + stored, 0, &[chunk(64, stored as u8)], b"m");
        if a.error != 0 {
            break a;
        }
        stored += 1;
        assert!(stored < 200, "the volume never fills");
    };
    assert_eq!(full.error, code::FULL, "{full:?}");
    // This volume takes about 113 such objects when empty: the 60 deleted ones are still there.
    assert!((40..=56).contains(&stored), "{stored} objects fitted beside 60 deleted ones that a locked snapshot holds");
    // Until the lock ends nobody gets the space back: not the device, and not by deleting more.
    let (d, _) = n.call(&filler, 2000, &req(msg::DELETE_SNAPSHOT, 300, 1, &[(0, V::U(SCHEDULED + 10))]), &[]);
    assert_eq!((d.error, d.detail), (code::LOCKED, Some(11_000)));
    assert_eq!(upload(&mut n, &other, 2, 5000, 0, &[chunk(64, 9)], b"m").error, code::FULL);
}

/// With the node's thirty daily snapshots on the volume: a device takes a snapshot and removes it again, and
/// after the owner restored an old one an object is deleted. Each has the engine look at every snapshot, which
/// is more blocks than the event loop's cache holds: the look must get on across the waits.
fn many_snapshots(n: &mut dyn Node) -> Vec<Ans> {
    const D: u64 = 86_400;
    let me = dev(1);
    let owner = Who { device: 9, rights: ALL, volume: Volume { snapshot: true, owner: true } };
    assert_eq!(upload(n, &me, 1, 1, 0, &[chunk(4, 1)], b"m").error, 0);
    n.schedule(Some(Schedule::DEFAULT));
    for day in 0..31 {
        n.tick(20_000 * D + day * D);
    }
    let now = 20_030 * D + 60;
    let (c, _) = n.call(&me, now, &req(msg::CREATE_SNAPSHOT, 1, 1, &[(0, V::U(3)), (1, V::U(0)), (2, V::B(b"x".to_vec()))]), &[]);
    let (d, _) = n.call(&me, now, &req(msg::DELETE_SNAPSHOT, 2, 1, &[(0, V::U(3))]), &[]);
    assert_eq!((c.error, d.error), (0, 0));
    // The snapshot of day 5 has number 32 + 20,005 mod 32.
    let (r, _) = n.call(&owner, now, &req(msg::RESTORE_SNAPSHOT, 3, 1, &[(0, V::U(SCHEDULED + 20_005 % 32))]), &[]);
    assert_eq!(r.error, 0, "{r:?}");
    let (x, _) = n.call(&me, now, &req(msg::DELETE_OBJECT, 4, 1, &[(0, V::U(1)), (1, V::U(1))]), &[]);
    assert_eq!(x.error, 0, "{x:?}");
    let s = n.call(&me, now, &req(msg::GET_STORAGE_STATUS, 5, 1, &[]), &[]).0;
    // Gone from the tree, and held by the snapshots: six blocks, or more until a walk (a restore counts what
    // it replaced as held).
    assert!(s.u(4) == 0 && s.u(5) >= 6, "{s:?}");
    // A second snapshot taken and removed, now with a restore behind it.
    let (c2, _) = n.call(&me, now, &req(msg::CREATE_SNAPSHOT, 6, 1, &[(0, V::U(4)), (1, V::U(0)), (2, V::B(b"y".to_vec()))]), &[]);
    let (d2, _) = n.call(&me, now, &req(msg::DELETE_SNAPSHOT, 7, 1, &[(0, V::U(4))]), &[]);
    assert_eq!((c2.error, d2.error), (0, 0));
    vec![c, d, r, x, s, c2, d2]
}

#[test]
fn every_snapshot_is_looked_at_through_the_event_loop_with_thirty_on_the_volume() {
    let a = many_snapshots(&mut direct());
    let b = many_snapshots(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// A volume with every snapshot it can have (32 of devices, the node's 30), each of another tree, and then
/// every kind of command that looks at snapshots: a listing, a write at the limit (the node counts again, over
/// every snapshot), deletes of objects, the removal of every device snapshot from the newest down, two
/// restores, and forty more days of the schedule (expiry, a new snapshot and the reclaim walk each day).
fn full_of_snapshots(n: &mut dyn Node) -> Vec<Ans> {
    const D: u64 = 86_400;
    let me = dev(1);
    let owner = Who { device: 9, rights: ALL, volume: Volume { snapshot: true, owner: true } };
    let mut log = vec![];
    let day0 = 20_000 * D;
    AT.with(|a| a.set(day0));
    // Each device snapshot names a tree with one object more and one less than the one before.
    assert_eq!(upload(n, &me, 1, 100, 0, &[chunk(2, 100)], b"m").error, 0);
    for i in 0..32u64 {
        assert_eq!(upload(n, &me, 1, 101 + i, 0, &[chunk(2, i as u8)], b"m").error, 0, "object {i}");
        let (x, _) = n.call(&me, day0, &req(msg::DELETE_OBJECT, 1, 1, &[(0, V::U(100 + i)), (1, V::U(1))]), &[]);
        assert_eq!(x.error, 0, "{x:?}");
        let (c, _) = n.call(&me, day0, &req(msg::CREATE_SNAPSHOT, 2, 1, &[(0, V::U(i)), (1, V::U(0)), (2, V::B(b"d".to_vec()))]), &[]);
        assert_eq!(c.error, 0, "snapshot {i}: {c:?}");
    }
    n.schedule(Some(Schedule::DEFAULT));
    for day in 0..31 {
        n.tick(day0 + day * D);
    }
    let now = day0 + 30 * D + 60;
    AT.with(|a| a.set(now));
    let (mut snaps, mut cursor) = (0, 0u64);
    loop {
        let (l, _) = n.call(&me, now, &req(msg::LIST_SNAPSHOTS, 600 + snaps, 1, &[(0, V::U(cursor))]), &[]);
        assert_eq!(l.error, 0, "{l:?}");
        snaps += l.raw(0).matches("],[").count() as u64 + u64::from(l.raw(0) != "[]");
        match l.raw(1).as_str() {
            "null" => break,
            c => cursor = c.parse().unwrap(),
        }
    }
    assert_eq!(snaps, 62, "32 of the device and the node's 30");

    // A limit just above what the namespace holds: the next object is refused, after the node counted again.
    let s = n.call(&me, now, &req(msg::GET_STORAGE_STATUS, 3, 1, &[]), &[]).0;
    let (live, held) = (s.u(4), s.u(5));
    assert!(live > 0 && held > 0, "{s:?}");
    let (q, _) = n.call(&owner, now, &req(msg::SET_QUOTA, 4, 1, &[(0, V::U(live + held + 2))]), &[]);
    assert_eq!(q.error, 0, "{q:?}");
    let full = upload_or_abort_at(n, &me, 1, 200, &[chunk(8, 200)], now);
    assert_eq!(full.error, code::QUOTA, "{full:?}");
    log.push(full);
    let (q, _) = n.call(&owner, now, &req(msg::SET_QUOTA, 5, 1, &[(0, V::U(0))]), &[]);
    assert_eq!(q.error, 0, "{q:?}");

    // Every device snapshot removed, the newest first: each time the engine looks for the next newest.
    for i in (0..32u64).rev() {
        let (d, _) = n.call(&me, now, &req(msg::DELETE_SNAPSHOT, 10 + i, 1, &[(0, V::U(i))]), &[]);
        assert_eq!(d.error, 0, "snapshot {i}: {d:?}");
    }
    // Two restores of the node's snapshots, an object deleted after each, and a device snapshot between.
    for (k, day) in [(0u64, 3u64), (1, 17)] {
        let (r, _) = n.call(&owner, now, &req(msg::RESTORE_SNAPSHOT, 50 + k, 1, &[(0, V::U(SCHEDULED + (20_000 + day) % 32))]), &[]);
        assert_eq!(r.error, 0, "{r:?}");
        let (x, _) = n.call(&me, now, &req(msg::DELETE_OBJECT, 52 + k, 1, &[(0, V::U(132)), (1, V::U(1))]), &[]);
        assert_eq!(x.error, 0, "{x:?}");
        let (c, _) = n.call(&me, now, &req(msg::CREATE_SNAPSHOT, 54 + k, 1, &[(0, V::U(k)), (1, V::U(0)), (2, V::B(b"r".to_vec()))]), &[]);
        assert_eq!(c.error, 0, "{c:?}");
        assert_eq!(upload(n, &me, 1, 300 + k, 0, &[chunk(2, 77)], b"m").error, 0);
    }
    // Forty more days: every one of the first thirty expires, a new one is taken each day, the walk runs.
    for day in 31..71 {
        n.tick(day0 + day * D);
        assert!(!n.snapshot_skipped(), "day {day}");
    }
    let end = day0 + 70 * D + 60;
    let (l, _) = n.call(&me, end, &req(msg::LIST_SNAPSHOTS, 700, 1, &[(0, V::U(SCHEDULED))]), &[]);
    assert_eq!(l.error, 0, "{l:?}");
    let s = n.call(&me, end, &req(msg::GET_STORAGE_STATUS, 701, 1, &[]), &[]).0;
    assert_eq!(s.error, 0);
    let (v, _) = n.call(&me, end, &req(msg::VERIFY_OBJECT, 702, 1, &[(0, V::U(301))]), &[]);
    assert_eq!(v.error, 0, "{v:?}");
    log.extend([l, s, v]);
    AT.with(|a| a.set(0));
    log
}

#[test]
fn a_volume_full_of_snapshots_answers_every_command_through_the_event_loop() {
    let a = full_of_snapshots(&mut direct());
    let b = full_of_snapshots(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
    // With the allocation map and the ledger, as the device runs it: the same but for the blocks in use
    // (status key 2), where the map's own blocks count.
    let mut c = full_of_snapshots(&mut looped_with_a_map());
    let (mut plain, map_used) = (a.clone(), c[2].u(2));
    for l in [&mut plain, &mut c] {
        l[2].fields.retain(|(k, _)| *k != 2);
    }
    assert_eq!(plain, c, "and with the allocation map and the ledger");
    assert!((a[2].u(2)..a[2].u(2) + 64).contains(&map_used), "the map's own blocks: {map_used}");
}

/// A volume with a snapshot filled to the last block a chunk may take, then emptied: more deletes than the reserve
/// has room for, so some of them walk, also with no room left for the commit a reclaim begins with.
fn full_then_emptied(n: &mut dyn Node) -> Vec<Ans> {
    let me = dev(1);
    let mut log = vec![];
    for id in 1..=80u64 {
        assert_eq!(upload(n, &me, 1, id, 0, &[chunk(1, id as u8)], b"m").error, 0);
    }
    let (c, _) = n.call(&me, 0, &req(msg::CREATE_SNAPSHOT, 1, 1, &[(0, V::U(1)), (1, V::U(0)), (2, V::B(b"s".to_vec()))]), &[]);
    assert_eq!(c.error, 0, "{c:?}");
    for (k, blocks) in [256usize, 32, 4, 1].into_iter().enumerate() {
        let full = (0..2000u64).map(|i| upload_or_abort(n, &me, 1, 10_000 * (k as u64 + 1) + i, &[chunk(blocks, i as u8)])).find(|a| a.error != 0).expect("the volume fills");
        assert_eq!(full.error, code::FULL, "{full:?}");
    }
    for id in 1..=80u64 {
        let (d, _) = n.call(&me, 0, &req(msg::DELETE_OBJECT, 3, 1, &[(0, V::U(id)), (1, V::U(1))]), &[]);
        assert_eq!(d.error, 0, "delete {id} on a full volume: {d:?}");
    }
    for id in [10_000, 10_001] {
        let (v, _) = n.call(&me, 0, &req(msg::VERIFY_OBJECT, 4, 1, &[(0, V::U(id))]), &[]);
        assert_eq!(v.error, 0, "{v:?}");
        log.push(v);
    }
    log
}

#[test]
fn a_full_volume_is_emptied_through_the_event_loop() {
    let a = full_then_emptied(&mut direct());
    assert_eq!(a, full_then_emptied(&mut looped()), "the same answers through the event loop");
    assert_eq!(a, full_then_emptied(&mut looped_with_a_map()), "and with the allocation map and the ledger");
}

/// The schedule on a volume nobody writes to: after the first thirty days every day removes a snapshot and
/// takes one, and the space in use stays where it is. With the allocation map and the ledger too, as the
/// device runs it.
#[test]
fn half_a_year_of_the_schedule_on_an_idle_volume_takes_no_more_space() {
    const D: u64 = 86_400;
    for (name, mut n) in [("plain", looped()), ("with a map", looped_with_a_map())] {
        let used = |n: &mut Looped, at: u64| n.call(&dev(1), at, &req(msg::GET_STORAGE_STATUS, 3, 1, &[]), &[]).0.u(2);
        full_of_snapshots(&mut n);
        // The script ends on day 70 with thirty of the node's snapshots and two of a device.
        let day0 = 20_000 * D;
        let before = used(&mut n, day0 + 70 * D + 120);
        for day in 71..250u64 {
            n.tick(day0 + day * D);
            assert!(!n.snapshot_skipped(), "{name}: day {day}");
        }
        let after = used(&mut n, day0 + 249 * D + 120);
        assert_eq!(after, before, "{name}: blocks in use after 179 more days");
        // About ten blocks a snapshot: its record and the path of the tree that day's commit wrote.
        assert!(after < 400, "{name}: {after}");
    }
}

/// An object read as a snapshot holds it: an older version, one since deleted, a listing of that time; nothing
/// is restored. With the node's thirty snapshots beside the device's.
fn from_a_snapshot(n: &mut dyn Node) -> Vec<Ans> {
    const D: u64 = 86_400;
    let me = dev(1);
    let day0 = 20_000 * D;
    AT.with(|a| a.set(day0));
    let mut log = vec![];
    assert_eq!(upload(n, &me, 1, 1, 0, &[chunk(3, 10), chunk(2, 11)], b"first").error, 0);
    assert_eq!(upload(n, &me, 1, 2, 0, &[chunk(2, 20)], b"second").error, 0);
    assert_eq!(upload(n, &me, 2, 7, 0, &[chunk(1, 70)], b"other namespace").error, 0);
    let (c, _) = n.call(&me, day0, &req(msg::CREATE_SNAPSHOT, 1, 1, &[(0, V::U(3)), (1, V::U(0)), (2, V::B(b"x".to_vec()))]), &[]);
    assert_eq!(c.error, 0, "{c:?}");
    // Since the snapshot: object 1 replaced, object 2 deleted, object 9 new.
    assert_eq!(upload(n, &me, 1, 1, 1, &[chunk(4, 99)], b"newer").error, 0);
    let (x, _) = n.call(&me, day0, &req(msg::DELETE_OBJECT, 2, 1, &[(0, V::U(2)), (1, V::U(1))]), &[]);
    assert_eq!(x.error, 0, "{x:?}");
    assert_eq!(upload(n, &me, 1, 9, 0, &[chunk(1, 90)], b"ninth").error, 0);
    n.schedule(Some(Schedule::DEFAULT));
    for day in 0..31 {
        n.tick(day0 + day * D);
    }
    let now = day0 + 30 * D + 60;

    // Now: the new version, and object 2 is gone.
    let (g, _) = n.call(&me, now, &req(msg::GET_OBJECT, 10, 1, &[(0, V::U(1))]), &[]);
    assert_eq!((g.error, g.u(0), g.u(1), g.b(2)), (0, 2, 1, b"newer".to_vec()), "{g:?}");
    assert_eq!(n.call(&me, now, &req(msg::GET_OBJECT, 11, 1, &[(0, V::U(2))]), &[]).0.error, code::NOT_FOUND);
    // In the snapshot: the first version, with its two chunks whole and in parts, and object 2 as it was.
    let (g, _) = n.call(&me, now, &req(msg::GET_OBJECT, 12, 1, &[(0, V::U(1)), (4, V::U(3))]), &[]);
    assert_eq!((g.error, g.u(0), g.u(1), g.b(2)), (0, 1, 2, b"first".to_vec()), "{g:?}");
    log.push(g);
    for (i, want) in [chunk(3, 10), chunk(2, 11)].iter().enumerate() {
        let (a, d) = n.call(&me, now, &req(msg::GET_OBJECT, 13 + i as u64, 1, &[(0, V::U(1)), (1, V::U(i as u64)), (4, V::U(3))]), &[]);
        assert_eq!((a.error, &d), (0, want), "chunk {i}: {a:?}");
        assert_eq!(a.b(2), sha(want).to_vec());
        log.push(a);
    }
    let (a, d) = n.call(&me, now, &req(msg::GET_OBJECT, 16, 1, &[(0, V::U(1)), (1, V::U(0)), (2, V::U(1)), (3, V::U(2)), (4, V::U(3))]), &[]);
    assert_eq!((a.error, d.as_slice()), (0, &chunk(3, 10)[BLOCK..3 * BLOCK]), "{a:?}");
    let (g, d) = n.call(&me, now, &req(msg::GET_OBJECT, 17, 1, &[(0, V::U(2)), (1, V::U(0)), (4, V::U(3))]), &[]);
    assert_eq!((g.error, d), (0, chunk(2, 20)), "{g:?}");
    // What came after the snapshot is not in it.
    assert_eq!(n.call(&me, now, &req(msg::GET_OBJECT, 18, 1, &[(0, V::U(9)), (4, V::U(3))]), &[]).0.error, code::NOT_FOUND);
    // The listing of that time, and the one of now.
    let (l, _) = n.call(&me, now, &req(msg::LIST_OBJECTS, 19, 1, &[(2, V::U(3))]), &[]);
    assert!(l.error == 0 && l.raw(0).starts_with("[[1,1,2,") && l.raw(0).contains("],[2,1,1,") && !l.raw(0).contains("[9,"), "{l:?}");
    assert_eq!(l.raw(1), "null", "namespace 2's object is not listed");
    let (l2, _) = n.call(&me, now, &req(msg::LIST_OBJECTS, 20, 1, &[]), &[]);
    assert!(l2.raw(0).starts_with("[[1,2,1,") && l2.raw(0).contains("],[9,1,1,") && !l2.raw(0).contains("[2,"), "{l2:?}");
    log.extend([l, l2]);
    // Namespace 2 reads its own object from the snapshot, and not namespace 1's object 1.
    let (o, d) = n.call(&me, now, &req(msg::GET_OBJECT, 21, 2, &[(0, V::U(7)), (1, V::U(0)), (4, V::U(3))]), &[]);
    assert_eq!((o.error, d), (0, chunk(1, 70)));
    assert_eq!(n.call(&me, now, &req(msg::GET_OBJECT, 22, 2, &[(0, V::U(1)), (4, V::U(3))]), &[]).0.error, code::NOT_FOUND);
    // One of the node's own snapshots reads the same way: the last day's holds the state of now.
    let newest = SCHEDULED + (20_030 % 32);
    let (g, _) = n.call(&me, now, &req(msg::GET_OBJECT, 23, 1, &[(0, V::U(9)), (4, V::U(newest))]), &[]);
    assert_eq!((g.error, g.b(2)), (0, b"ninth".to_vec()), "{g:?}");
    // No such snapshot, no such number, and a device that may not read.
    assert_eq!(n.call(&me, now, &req(msg::GET_OBJECT, 24, 1, &[(0, V::U(1)), (4, V::U(5))]), &[]).0.error, code::NOT_FOUND);
    assert_eq!(n.call(&me, now, &req(msg::LIST_OBJECTS, 25, 1, &[(2, V::U(5))]), &[]).0.error, code::NOT_FOUND);
    assert_eq!(n.call(&me, now, &req(msg::GET_OBJECT, 26, 1, &[(0, V::U(1)), (4, V::U(64))]), &[]).0.error, code::BAD_MESSAGE);
    assert_eq!(n.call(&me, now, &req(msg::LIST_OBJECTS, 27, 1, &[(2, V::U(64))]), &[]).0.error, code::BAD_MESSAGE);
    let blind = Who { device: 4, rights: Rights { write: true, ..Rights::default() }, volume: Volume::default() };
    assert_eq!(n.call(&blind, now, &req(msg::GET_OBJECT, 28, 1, &[(0, V::U(1)), (4, V::U(3))]), &[]).0.error, code::DENIED);
    // Nothing was restored or changed by any of it: the state of now is as before, and a write goes on.
    let (g, _) = n.call(&me, now, &req(msg::GET_OBJECT, 29, 1, &[(0, V::U(1))]), &[]);
    assert_eq!((g.error, g.u(0), g.b(2)), (0, 2, b"newer".to_vec()));
    AT.with(|a| a.set(now));
    assert_eq!(upload(n, &me, 1, 30, 0, &[chunk(1, 30)], b"after").error, 0);
    // Once the snapshot is gone, so is what only it held.
    let (d, _) = n.call(&me, now, &req(msg::DELETE_SNAPSHOT, 31, 1, &[(0, V::U(3))]), &[]);
    assert_eq!(d.error, 0, "{d:?}");
    assert_eq!(n.call(&me, now, &req(msg::GET_OBJECT, 32, 1, &[(0, V::U(2)), (4, V::U(3))]), &[]).0.error, code::NOT_FOUND);
    AT.with(|a| a.set(0));
    log
}

#[test]
fn an_object_is_read_as_a_snapshot_holds_it_and_nothing_is_restored() {
    let a = from_a_snapshot(&mut direct());
    let b = from_a_snapshot(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
    let c = from_a_snapshot(&mut looped_with_a_map());
    assert_eq!(a, c, "and with the allocation map and the ledger");
}

/// `REMOVE_DEVICE` (`docs/storage/revoked-device-access.md`): the owner's, never on the device that asks, and
/// the session layer is asked once per request.
fn remove_device(n: &mut dyn Node) -> Vec<Ans> {
    let owner = Who { device: 9, rights: ALL, volume: Volume { snapshot: true, owner: true } };
    let other = dev(1);
    let ask = |n: &mut dyn Node, who: &Who, r: u64, fields: &[(u64, V)]| n.call(who, 1000, &req(msg::REMOVE_DEVICE, r, 1, fields), &[]).0;
    let asked = || PAIRED.with(|p| p.borrow().as_ref().map(|p| (p.0.clone(), p.1)));
    // A session layer that does not take it: the command is not known here.
    PAIRED.with(|p| *p.borrow_mut() = None);
    let unsupported = ask(n, &owner, 1, &[(0, V::U(4))]);
    assert_eq!(unsupported.error, code::UNKNOWN_COMMAND);

    PAIRED.with(|p| *p.borrow_mut() = Some((vec![1, 4, 9], 0)));
    // Not the owner; no device named; a field that is not one; the asking device itself: the session layer
    // is not asked.
    let denied = ask(n, &other, 2, &[(0, V::U(4))]);
    let empty = ask(n, &owner, 3, &[]);
    let odd = ask(n, &owner, 4, &[(0, V::U(4)), (1, V::U(1))]);
    let itself = ask(n, &owner, 5, &[(0, V::U(9))]);
    assert_eq!((denied.error, empty.error, odd.error, itself.error), (code::DENIED, code::BAD_MESSAGE, code::BAD_MESSAGE, code::DENIED));
    assert_eq!(asked(), Some((vec![1, 4, 9], 0)));
    // The owner removes device 4: asked once, and the answer names it.
    let gone = ask(n, &owner, 6, &[(0, V::U(4))]);
    assert_eq!(gone.error, 0, "{gone:?}");
    assert_eq!(gone.u(0), 4);
    assert_eq!(asked(), Some((vec![1, 9], 1)));
    // Again: no such device now. A caller that runs the command twice reads this as done.
    let again = ask(n, &owner, 7, &[(0, V::U(4))]);
    assert_eq!(again.error, code::NOT_FOUND);
    assert_eq!(asked(), Some((vec![1, 9], 2)));
    // Nothing of the volume changed: the other device stores and reads as before.
    assert_eq!(upload(n, &other, 1, 50, 0, &[chunk(64, 50)], b"m").error, 0);
    PAIRED.with(|p| *p.borrow_mut() = None);
    vec![unsupported, denied, empty, odd, itself, gone, again]
}

#[test]
fn the_owner_removes_a_device_at_the_node_and_no_device_removes_itself() {
    let a = remove_device(&mut direct());
    let b = remove_device(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// A link object (`hsp_core::LINK_FIRST`) is its device's own: written and deleted only by the device whose
/// number ends in the object's low 16 bits, and only as one block that names that device. So no device
/// states another's number at this node.
fn links(n: &mut dyn Node) -> Vec<Ans> {
    use hsp_core::LINK_FIRST;
    let (five, six) = (dev(0x9000_0000_0001_0005), dev(0x7000_0000_0002_0006));
    let slot = |d: &Who| u64::from(LINK_FIRST) | (d.device & 0xFFFF);
    // One block that names `number` where a link holds it.
    let link = |number: u64| {
        let mut b = chunk(1, 3);
        b[40..48].copy_from_slice(&number.to_be_bytes());
        b
    };
    let delete = |n: &mut dyn Node, who: &Who, id: u64, base: u64| n.call(who, 0, &req(msg::DELETE_OBJECT, 9, 1, &[(0, V::U(id)), (1, V::U(base))]), &[]).0;
    // Its own link, naming itself.
    let own = upload(n, &five, 1, slot(&five), 0, &[link(five.device)], b"m");
    assert_eq!(own.error, 0, "{own:?}");
    // Another device's object; its own object naming another; two chunks; more than one block.
    let theirs = upload_or_abort(n, &five, 1, slot(&six), &[link(five.device)]);
    let lie = upload_or_abort(n, &six, 1, slot(&six), &[link(five.device)]);
    let two = upload_or_abort(n, &six, 1, slot(&six), &[link(six.device), link(six.device)]);
    let mut long = link(six.device);
    long.extend(chunk(1, 4));
    let long = upload_or_abort(n, &six, 1, slot(&six), &[long]);
    assert_eq!((theirs.error, lie.error, two.error, long.error), (code::DENIED, code::DENIED, code::DENIED, code::DENIED));
    // The other device does not take it away; its own device does. An object just below the range is any object.
    let taken = delete(n, &six, slot(&five), 1);
    let gone = delete(n, &five, slot(&five), 1);
    assert_eq!((taken.error, gone.error), (code::DENIED, 0), "{gone:?}");
    let below = upload(n, &six, 1, u64::from(LINK_FIRST) - 1, 0, &[chunk(2, 9)], b"m");
    assert_eq!(below.error, 0);
    vec![own, theirs, lie, two, long, taken, gone, below]
}

#[test]
fn a_link_is_written_and_deleted_by_its_own_device_only_and_names_that_device() {
    let a = links(&mut direct());
    let b = links(&mut looped());
    assert_eq!(a, b, "the same answers through the event loop");
}

/// **A tripwire, not a test of the kernel.** The kernel's storage service (`os/kernel/kernel/src/storsvc.rs`,
/// `os/kernel/el0-stor`, HomePods') builds this crate and has gate rows of its own that look for these
/// values; those rows are not in CI. Twice a change here broke them unseen: #2369 (the stack) and #2990 (the
/// schedule's label went from `hp-sched` to `hp-schd2`, and `[P-stor-hsp]` failed on main until HomePods
/// found it, 2026-12-27).
///
/// **If this test fails, you changed something the kernel's rows may read.** Do not just update the value:
/// say so in `os/conductor/WORKER_CORE_SYNC.md` in the same PR, with what changed and what a row that
/// compared the old value would now see. Then update the value here.
#[test]
fn what_the_kernels_storage_rows_read_has_not_changed_without_a_note_to_homepods() {
    use hsp_core::{Schedule, ACTIVITY_WINDOW, DEVICE_LOCK_MAX, LINK_FIRST, LINK_LAST, MASS_CHANGE, SCHEDULED, SCHEDULE_MARK, SCHEDULE_MARK_DAYS, VERSION};
    assert_eq!(VERSION, 1);
    // The label of the node's own snapshots: a row that lists snapshots tells the node's from a device's by it.
    assert_eq!((SCHEDULE_MARK, SCHEDULE_MARK_DAYS, SCHEDULED), (b"hp-schd2", b"hp-sched", 32));
    assert_eq!(Schedule::DEFAULT, Schedule { every: 86_400, keep: 30, lock: 30 * 86_400 });
    assert_eq!((Schedule::EVERY_MIN, Schedule::EVERY_MAX, Schedule::KEEP_MIN, Schedule::KEEP_MAX, Schedule::LOCK_MAX, Schedule::FLOOR), (21_600, 604_800, 2, 31, 2_592_000, 604_800));
    assert_eq!((DEVICE_LOCK_MAX, ACTIVITY_WINDOW, MASS_CHANGE), (2_592_000, 3600, 100));
    assert_eq!((LINK_FIRST, LINK_LAST), (0xFFFE_0000, 0xFFFE_FFFF));
    let numbers = [
        msg::LIST_OBJECTS, msg::BEGIN_PUT, msg::PUT_CHUNK, msg::COMMIT_OBJECT, msg::RESUME_TRANSFER, msg::ABORT_TRANSFER, msg::GET_OBJECT, msg::DELETE_OBJECT, msg::VERIFY_OBJECT,
        msg::GET_STORAGE_STATUS, msg::SET_QUOTA, msg::SET_SCHEDULE, msg::REMOVE_DEVICE, msg::CREATE_SNAPSHOT, msg::RESTORE_SNAPSHOT, msg::LIST_SNAPSHOTS, msg::DELETE_SNAPSHOT,
    ];
    assert_eq!(numbers, [0x10, 0x20, 0x21, 0x22, 0x23, 0x24, 0x30, 0x31, 0x32, 0x40, 0x41, 0x42, 0x43, 0x50, 0x51, 0x52, 0x53]);
    let codes = [
        code::BAD_MESSAGE, code::UNSUPPORTED_VERSION, code::UNKNOWN_COMMAND, code::UNSUPPORTED_EXTENSION, code::DENIED, code::NOT_FOUND, code::CONFLICT, code::TOO_MANY, code::BAD_TRANSFER,
        code::INCOMPLETE, code::MISMATCH, code::TOO_LARGE, code::FULL, code::DAMAGED, code::UNAVAILABLE, code::BUSY, code::EXISTS, code::LOCKED, code::NO_CLOCK, code::OUT_OF_ORDER, code::QUOTA,
        code::BAD_SCHEDULE,
    ];
    assert_eq!(codes, core::array::from_fn::<u64, 22, _>(|i| i as u64 + 1));

    // The status answer's fields, on a fresh volume and with a schedule: a row that reads the whole answer
    // sees exactly these keys. (13, the asking device's number, came with #3042.)
    let keys = |a: &Ans| a.fields.iter().map(|f| f.0).collect::<Vec<_>>();
    let me = dev(1);
    for mut n in [Box::new(direct()) as Box<dyn Node>, Box::new(looped())] {
        let fresh = n.call(&me, 1000, &req(msg::GET_STORAGE_STATUS, 1, 1, &[]), &[]).0;
        assert_eq!((fresh.error, keys(&fresh)), (0, vec![0, 1, 2, 3, 4, 5, 6, 13]), "{fresh:?}");
        assert_eq!(fresh.u(13), 1);
        n.schedule(Some(Schedule::DEFAULT));
        let scheduled = n.call(&me, 1000, &req(msg::GET_STORAGE_STATUS, 2, 1, &[]), &[]).0;
        assert_eq!(keys(&scheduled), vec![0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 13], "{scheduled:?}");
    }
}
