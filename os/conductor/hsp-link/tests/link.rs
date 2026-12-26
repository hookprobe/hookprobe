// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HSP between two machines: the client (`hsp-client`) on a device, the command core (`hsp-core`) on the storage
//! engine on a node, and between them HTP v2 records (`htp-wire`) on a link that loses, repeats and reorders
//! datagrams. Every exchange of every transfer goes through `hsp-link`.
use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_client::{Client, Download, Got, Sent, Source, Upload};
use hsp_core::{Authority, Core, Rights, Volume};
use hsp_link::{kind, Call, Error, Frame, Path, Server, ACK, BURST, FRAME_MAX, GROW, HEAD, PART, PARTS, RTO_MAX_MS, RTO_MIN_MS, RTO_MS, STREAM_MAX, TRIES, WINDOW_MIN};
use hsp_link::remote::{self, Event, Remote, DATAGRAM_MAX};
use htp_wire::{Inner, Session, Table, BODY, KEEPALIVE_MS, OVERHEAD};

const WINDOW: u32 = 16;
const MSG_MAX: usize = 1400;
const BULK: usize = WINDOW as usize * BLOCK;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Addr(u32);

/// The device a session belongs to: who it is comes from the session, never from a message.
struct Who(u64);
impl Authority for Who {
    fn device(&self) -> u64 {
        self.0
    }
    fn rights(&self, _: u8, _: Option<&[u8]>) -> Rights {
        Rights { read: true, write: true, delete: true, status: true }
    }
    fn volume(&self, _: Option<&[u8]>) -> Volume {
        Volume::default()
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn chance(&mut self, per_mille: u64) -> bool {
        self.next() % 1000 < per_mille
    }
}

/// One direction of a path: what was sent and when it arrives.
#[derive(Default)]
struct Wire {
    queue: Vec<(i64, Addr, Vec<u8>)>,
    sent: usize,
    lost: usize,
}

/// A path between a device and the node.
struct Link {
    rng: Rng,
    loss: u64,
    repeat: u64,
    /// Delay of a datagram: 5 ms and up to this much more, so datagrams pass each other.
    jitter: u64,
    up: Wire,
    down: Wire,
}

impl Link {
    fn new(seed: u64, loss: u64, repeat: u64, jitter: u64) -> Link {
        Link { rng: Rng(seed | 1), loss, repeat, jitter, up: Wire::default(), down: Wire::default() }
    }
    fn send(&mut self, up: bool, now: i64, from: Addr, d: Vec<u8>) {
        let (lost, twice) = (self.rng.chance(self.loss), self.rng.chance(self.repeat));
        let mut at = || now + 5 + (self.rng.next() % (self.jitter + 1)) as i64;
        let times = [at(), at()];
        let w = if up { &mut self.up } else { &mut self.down };
        w.sent += 1;
        if lost {
            w.lost += 1;
            return;
        }
        w.queue.push((times[0], from, d.clone()));
        if twice {
            w.queue.push((times[1], from, d));
        }
    }
    /// The datagrams of one direction that have arrived by `now`, in the order they arrive.
    fn due(&mut self, up: bool, now: i64) -> Vec<(Addr, Vec<u8>)> {
        let w = if up { &mut self.up } else { &mut self.down };
        w.queue.sort_by_key(|q| q.0);
        let n = w.queue.iter().take_while(|q| q.0 <= now).count();
        w.queue.drain(..n).map(|(_, a, d)| (a, d)).collect()
    }
    fn next_arrival(&self) -> Option<i64> {
        self.up.queue.iter().chain(&self.down.queue).map(|q| q.0).min()
    }
}

/// The node: one port, a session and a `Server` for each device, one command core on one store.
struct Node {
    fs: Fs<'static, Ram>,
    core: Core<'static>,
    table: Table<'static, Addr>,
    servers: Vec<Server>,
    /// Per session: the request being put together, and the answer being sent.
    request: Vec<Vec<u8>>,
    answer: Vec<Vec<u8>>,
    /// Commands the core has run.
    calls: usize,
    /// Datagrams that did not open, or frames that were dropped.
    dropped: usize,
}

const NODE: Addr = Addr(1);

fn node(devices: u32) -> (Node, Vec<Device>) {
    let mut d = Ram::new(8192);
    Fs::format(&mut d).unwrap();
    let bitmap = Box::leak(vec![0u64; hpsf::Space::words(8192)].into_boxed_slice());
    let block = Box::leak(Box::new([0u8; BLOCK]));
    let mut fs = Fs::mount(d, bitmap, block).unwrap();
    fs.keep_use(Box::leak(Box::new(hpsf::quota::Usage::new())));
    fs.forget_transfers().unwrap();
    let hashes = Box::leak(vec![[0u8; 32]; 64].into_boxed_slice());
    let slots: &'static mut [Option<Session<Addr>>] = Box::leak((0..8).map(|_| None).collect::<Vec<_>>().into_boxed_slice());
    let mut table = Table::new(slots);
    let mut phones = vec![];
    for p in 0..devices {
        let (k_up, k_down) = ([p as u8 + 10; 32], [p as u8 + 100; 32]);
        table.insert(Session::new(1000 + p, 5000 + p, k_down, k_up, Addr(100 + p), 0)).unwrap();
        phones.push(Device { remote: Remote::new(Session::new(5000 + p, 1000 + p, k_up, k_down, (), 0)), addr: Addr(100 + p), exchanges: 0 });
    }
    let n = devices as usize;
    let node = Node { fs, core: Core::new([7; 32], hashes), table, servers: vec![Server::new(); n], request: vec![vec![0; STREAM_MAX]; n], answer: vec![vec![0; MSG_MAX + BULK]; n], calls: 0, dropped: 0 };
    (node, phones)
}

struct Device {
    /// Its end of the session: the app core's code, not the test's.
    remote: Remote,
    /// Where its datagrams come from now.
    addr: Addr,
    exchanges: usize,
}

fn sealed<A>(s: &mut Session<A>, now: i64, frame: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 1 + frame.len() + OVERHEAD];
    let len = Inner::Storage(frame).write(&mut d[BODY..]).unwrap();
    let n = s.seal(now, &mut d, len).unwrap();
    d.truncate(n);
    d
}

impl Node {
    /// A datagram arrived on the node's port.
    fn datagram(&mut self, link: &mut Link, now: i64, from: Addr, mut d: Vec<u8>) {
        let Ok(r) = self.table.receive(now, from, &mut d) else {
            self.dropped += 1;
            return;
        };
        let frame = match Inner::parse(&d[BODY..BODY + r.len]) {
            Ok(Inner::Storage(frame)) => frame,
            Ok(Inner::Keepalive) => return,
            _ => {
                self.dropped += 1;
                return;
            }
        };
        let slot = r.slot;
        let mut reply = [0u8; ACK];
        let Ok(t) = self.servers[slot].receive(now, frame, &mut self.request[slot], &mut reply) else {
            self.dropped += 1;
            return;
        };
        if t.reply_len > 0 {
            let s = self.table.get_mut(slot).unwrap();
            link.send(false, now, NODE, sealed(s, now, &reply[..t.reply_len]));
        }
        if let Some((message, total)) = t.whole {
            // The device is the session's: slot 0 is device 1.
            let who = Who(slot as u64 + 1);
            let (out, data_out) = self.answer[slot].split_at_mut(MSG_MAX);
            let (msg, data) = self.request[slot][..total].split_at(message);
            self.calls += 1;
            let r = self.core.handle(&mut self.fs, &who, now as u64 / 1000, msg, data, out, data_out).expect("a direct engine never waits");
            // The answer's message, then its bulk data straight after it.
            self.answer[slot].copy_within(MSG_MAX..MSG_MAX + r.data, r.len);
            self.servers[slot].answer(r.len, r.len + r.data).unwrap();
        }
        self.send(link, now);
    }
    /// Everything the node has to send now.
    fn send(&mut self, link: &mut Link, now: i64) {
        for slot in 0..self.servers.len() {
            let mut f = [0u8; FRAME_MAX];
            while let Ok(Some(n)) = self.servers[slot].poll(now, &self.answer[slot], &mut f) {
                let s = self.table.get_mut(slot).unwrap();
                link.send(false, now, NODE, sealed(s, now, &f[..n]));
            }
        }
    }
    fn deadline(&self) -> Option<i64> {
        self.servers.iter().filter_map(Server::deadline).min()
    }
}

/// One HSP command from `dev` and its answer: the message and the bulk data. Time moves as the link needs.
fn exchange(node: &mut Node, dev: &mut Device, link: &mut Link, now: &mut i64, msg: &[u8], bulk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), remote::Error> {
    dev.exchanges += 1;
    let request = [msg, bulk].concat();
    dev.remote.begin(msg.len(), request.len())?;
    let mut answer = vec![0u8; MSG_MAX + BULK];
    let mut out = [0u8; DATAGRAM_MAX];
    for _ in 0..1_000_000 {
        while let Some(n) = dev.remote.send(*now, &request, &mut out)? {
            link.send(true, *now, dev.addr, out[..n].to_vec());
        }
        node.send(link, *now);
        let (up, down) = (link.due(true, *now), link.due(false, *now));
        let arrived = up.len() + down.len();
        for (from, d) in up {
            node.datagram(link, *now, from, d);
        }
        for (_, mut d) in down {
            let Ok(r) = dev.remote.receive(*now, &mut d, &mut answer, &mut out) else { continue };
            if r.reply_len > 0 {
                link.send(true, *now, dev.addr, out[..r.reply_len].to_vec());
            }
            if let Event::Answer { message, total } = r.event {
                return Ok((answer[..message].to_vec(), answer[message..total].to_vec()));
            }
        }
        // What arrived may have more to send at this same instant.
        if arrived > 0 {
            continue;
        }
        // Nothing more happens now: on to the next arrival or the next wait that runs out.
        let next = [link.next_arrival(), Some(dev.remote.deadline()), node.deadline()].into_iter().flatten().min();
        *now = next.map_or(*now + 1, |t| t.max(*now + 1));
    }
    panic!("the exchange never ended")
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

fn put(node: &mut Node, dev: &mut Device, link: &mut Link, now: &mut i64, object: u32, base: u64, chunks: &[Vec<u8>]) -> u64 {
    let mut src = Chunks(chunks.to_vec());
    let mut hashes = vec![[0u8; 32]; chunks.len()];
    let mut u = Upload::new(Client::new(1), object, base, WINDOW, b"manifest", &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; BULK]);
    loop {
        let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
        let (answer, _) = exchange(node, dev, link, now, &msg[..s.msg], &bulk[..s.bulk]).unwrap();
        if let Sent::Done { generation } = u.answer(&answer).unwrap() {
            return generation;
        }
    }
}

fn get(node: &mut Node, dev: &mut Device, link: &mut Link, now: &mut i64, object: u32) -> (u64, Vec<Vec<u8>>) {
    let mut d = Download::new(Client::new(1), object, WINDOW);
    let mut msg = vec![0u8; 4096];
    let (mut generation, mut chunks) = (0, vec![]);
    while let Some(s) = d.next(&mut msg).unwrap() {
        let (answer, data) = exchange(node, dev, link, now, &msg[..s.msg], &[]).unwrap();
        match d.answer(&answer, &data).unwrap() {
            Got::Info { generation: g, .. } => generation = g,
            Got::Part { at, .. } => {
                if at == 0 {
                    chunks.push(vec![]);
                }
                chunks.last_mut().unwrap().extend(&data);
            }
        }
    }
    (generation, chunks)
}

#[test]
fn an_object_goes_up_and_comes_down_over_a_clean_link_with_no_frame_sent_twice() {
    let (mut node, mut devs) = node(1);
    let mut link = Link::new(1, 0, 0, 0);
    let mut now = 0;
    let chunks = vec![chunk(16, 1), chunk(16, 2), chunk(5, 3)];
    assert_eq!(put(&mut node, &mut devs[0], &mut link, &mut now, 7, 0, &chunks), 1);
    assert_eq!(get(&mut node, &mut devs[0], &mut link, &mut now, 7), (1, chunks));
    // The core ran each command once, and nothing was sent again: every part once, one acknowledgement each.
    assert_eq!((node.calls, node.dropped), (devs[0].exchanges, 0));
    assert_eq!(link.up.sent, link.down.sent, "a part one way is one acknowledgement the other way");
    // 37 blocks each way are 112 parts of bulk data at least; the rest are the commands' messages.
    let parts = (37 * BLOCK).div_ceil(PART);
    assert!(link.up.sent >= 2 * parts && link.up.sent < 2 * parts + 4 * devs[0].exchanges, "{} datagrams up", link.up.sent);
    // On a clean link no wait ran out: the whole transfer took link delays only.
    assert!(now < RTO_MS, "{now} ms");
    // Both ends found the path: every part of a message at once, and the 10 ms a round trip takes here.
    assert_eq!((devs[0].remote.path().window(), node.servers[0].path().window()), (PARTS as u32, PARTS as u32));
    assert_eq!((devs[0].remote.path().round_trip_ms(), node.servers[0].path().round_trip_ms()), (Some(10), Some(10)));
    assert_eq!(devs[0].remote.path().wait_ms(), RTO_MIN_MS, "the wait is never under the floor");
    assert_eq!(devs[0].remote.exchanges() as usize, devs[0].exchanges);
}

/// What the window is worth: the same 1 MiB up, 5 ms each way, with the window held at the first burst
/// and with it free to grow. Round trips are what a transfer costs on a path with delay.
#[test]
fn a_window_that_grows_halves_the_round_trips_of_a_transfer() {
    let run = |grow: bool| {
        let (mut node, mut devs) = node(1);
        let mut link = Link::new(1, 0, 0, 0);
        let mut now = 0;
        let chunks: Vec<Vec<u8>> = (0..16).map(|i| chunk(16, i)).collect();
        let mut src = Chunks(chunks.clone());
        let mut hashes = vec![[0u8; 32]; chunks.len()];
        let mut u = Upload::new(Client::new(1), 7, 0, WINDOW, b"manifest", &mut hashes);
        let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; BULK]);
        loop {
            if !grow {
                // Nothing known about the path: a new server takes the next exchange as its first.
                devs[0].remote.path_changed();
                node.servers[0] = Server::new();
            }
            let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
            let (answer, _) = exchange(&mut node, &mut devs[0], &mut link, &mut now, &msg[..s.msg], &bulk[..s.bulk]).unwrap();
            if let Sent::Done { .. } = u.answer(&answer).unwrap() {
                break;
            }
        }
        (now, devs[0].exchanges)
    };
    let (held, grown) = (run(false), run(true));
    assert_eq!(held.1, grown.1, "the same commands");
    println!("1 MiB up at 10 ms a round trip: {} ms with the window at {BURST}, {} ms with it growing by {GROW}", held.0, grown.0);
    // A 16-block part of a chunk is 49 parts: four bursts of 16 and their acknowledgements, or one of 49.
    assert!(grown.0 * 2 < held.0, "{} ms against {} ms", grown.0, held.0);
}

#[test]
fn objects_survive_a_link_that_loses_repeats_and_reorders() {
    for seed in 1..=6u64 {
        let (mut node, mut devs) = node(1);
        // One datagram in five lost, one in ten repeated, up to 40 ms apart.
        let mut link = Link::new(seed * 7919, 200, 100, 40);
        let mut now = 0;
        let v1 = vec![chunk(16, seed as u8), chunk(9, 2), chunk(1, 3)];
        let v2 = vec![chunk(3, 9), chunk(16, seed as u8 + 1)];
        assert_eq!(put(&mut node, &mut devs[0], &mut link, &mut now, 7, 0, &v1), 1, "seed {seed}");
        assert_eq!(get(&mut node, &mut devs[0], &mut link, &mut now, 7), (1, v1), "seed {seed}");
        assert_eq!(put(&mut node, &mut devs[0], &mut link, &mut now, 7, 1, &v2), 2, "seed {seed}");
        assert_eq!(get(&mut node, &mut devs[0], &mut link, &mut now, 7), (2, v2), "seed {seed}");
        // However often a request arrived, the core ran it once.
        assert_eq!(node.calls, devs[0].exchanges, "seed {seed}");
        assert!(link.up.lost > 10 && link.down.lost > 10, "seed {seed}: the link lost {} and {}", link.up.lost, link.down.lost);
        // Both ends timed the path (5 to 45 ms each way here) and kept a window inside its bounds.
        for p in [devs[0].remote.path(), node.servers[0].path()] {
            assert!((WINDOW_MIN..=PARTS as u32).contains(&p.window()) && (RTO_MIN_MS..=RTO_MAX_MS).contains(&p.wait_ms()), "seed {seed}: {p:?}");
            assert!(p.round_trip_ms().is_some_and(|t| (10..=400).contains(&t)), "seed {seed}: {p:?}");
        }
    }
}

#[test]
fn two_devices_on_one_port_are_served_apart_and_the_session_says_who_each_is() {
    let (mut node, mut devs) = node(2);
    let mut link = Link::new(5, 100, 50, 20);
    let mut now = 0;
    let (a, b) = (vec![chunk(4, 1)], vec![chunk(6, 2)]);
    let (first, rest) = devs.split_at_mut(1);
    assert_eq!(put(&mut node, &mut first[0], &mut link, &mut now, 1, 0, &a), 1);
    assert_eq!(put(&mut node, &mut rest[0], &mut link, &mut now, 2, 0, &b), 1);
    // Each reads the other's object: one namespace here, and rights are the Authority's, not the link's.
    assert_eq!(get(&mut node, &mut first[0], &mut link, &mut now, 2), (1, b));
    assert_eq!(get(&mut node, &mut rest[0], &mut link, &mut now, 1), (1, a));
    // The core counted each device's object under the device its session names.
    let seen: Vec<(u64, u32)> = node.core.activity(now as u64 / 1000).map(|x| (x.device, x.created)).collect();
    assert_eq!(seen, [(1, 1), (2, 1)]);
    // A record of device 2 under device 1's index does not open: nothing of it reaches a Server.
    let mut out = [0u8; DATAGRAM_MAX];
    rest[0].remote.begin(1, 1).unwrap();
    let n = rest[0].remote.send(now, &[0], &mut out).unwrap().unwrap();
    let mut forged = out[..n].to_vec();
    forged[4..8].copy_from_slice(&1000u32.to_le_bytes());
    let (dropped, calls, at) = (node.dropped, node.calls, node.servers[0].exchange());
    node.datagram(&mut link, now, Addr(101), forged);
    assert_eq!((node.dropped, node.calls, node.servers[0].exchange()), (dropped + 1, calls, at));
}

#[test]
fn a_device_that_moves_mid_transfer_is_answered_at_its_new_address() {
    let (mut node, mut devs) = node(1);
    let mut link = Link::new(3, 100, 0, 10);
    let mut now = 0;
    let chunks = vec![chunk(16, 4), chunk(16, 5)];
    let mut src = Chunks(chunks.clone());
    let mut hashes = vec![[0u8; 32]; 2];
    let mut u = Upload::new(Client::new(1), 3, 0, WINDOW, b"m", &mut hashes);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; BULK]);
    let mut step = 0;
    let generation = loop {
        // Wi-Fi to cellular after the second command.
        step += 1;
        if step == 3 {
            devs[0].addr = Addr(777);
            devs[0].remote.path_changed();
        }
        let s = u.next(&mut src, &mut msg, &mut bulk).unwrap();
        let (answer, _) = exchange(&mut node, &mut devs[0], &mut link, &mut now, &msg[..s.msg], &bulk[..s.bulk]).unwrap();
        if let Sent::Done { generation } = u.answer(&answer).unwrap() {
            break generation;
        }
    };
    assert_eq!(generation, 1);
    assert_eq!(node.table.get_mut(0).unwrap().addr, Addr(777));
    assert_eq!(get(&mut node, &mut devs[0], &mut link, &mut now, 3), (1, chunks));
}

#[test]
fn a_node_that_is_gone_ends_the_call_and_a_newer_exchange_ends_an_older_one() {
    // Nothing answers: the request's first burst is sent again after each wait, then the call gives up.
    let request = vec![9u8; 30 * PART];
    let mut call = Call::new(1, 100, request.len(), Path::new()).unwrap();
    let (mut f, mut now, mut sent) = ([0u8; FRAME_MAX], 0i64, 0usize);
    let end = loop {
        match call.poll(now, &request, &mut f) {
            Ok(Some(_)) => sent += 1,
            Ok(None) => now = call.deadline().expect("parts are unacknowledged"),
            Err(e) => break e,
        }
    };
    assert_eq!(end, Error::Timeout);
    // One burst of 16, then after each of the 8 waits half as many as before, never under 4: 8, 4, 4, ...
    assert_eq!((sent, TRIES, BURST, WINDOW_MIN), (16 + 8 + 4 * 7, 8, 16, 4));
    assert_eq!((call.path().window(), call.path().round_trip_ms()), (WINDOW_MIN, None));
    // 250 ms doubled each time up to 4 s: 0.25 + 0.5 + 1 + 2 + 4 x 5.
    assert_eq!(now, RTO_MS + 500 + 1000 + 2000 + 5 * RTO_MAX_MS);

    // The node holds a whole request of exchange 1 when exchange 2 begins: the old command's answer is refused.
    let (mut server, mut req, mut reply) = (Server::new(), vec![0u8; STREAM_MAX], [0u8; ACK]);
    let mut one = Call::new(1, 3, 3, Path::new()).unwrap();
    let n = one.poll(0, b"abc", &mut f).unwrap().unwrap();
    let t = server.receive(0, &f[..n], &mut req, &mut reply).unwrap();
    assert_eq!((t.whole, &req[..3]), (Some((3, 3)), &b"abc"[..]));
    // The same part again is acknowledged and not given again.
    assert_eq!(server.receive(0, &f[..n], &mut req, &mut reply).unwrap().whole, None);
    let mut two = Call::new(2, 2, 5, Path::new()).unwrap();
    let n2 = two.poll(0, b"hello", &mut f).unwrap().unwrap();
    assert_eq!(server.receive(0, &f[..n2], &mut req, &mut reply).unwrap().whole, Some((2, 5)));
    assert_eq!(server.exchange(), 2);
    // A part of the old exchange is dropped, and the answer goes to exchange 2 only.
    let mut old = Call::new(1, 3, 3, Path::new()).unwrap();
    let n1 = old.poll(0, b"abc", &mut f).unwrap().unwrap();
    assert_eq!(server.receive(0, &f[..n1], &mut req, &mut reply), Err(Error::Old));
    server.answer(1, 1).unwrap();
    assert_eq!(server.answer(1, 1), Err(Error::Unexpected), "one answer for one request");
    let n = server.poll(0, b"k", &mut f).unwrap().unwrap();
    assert_eq!(Frame::parse(&f[..n]), Ok(Frame::Part { answer: true, exchange: 2, index: 0, count: 1, message: 1, bytes: b"k" }));
    assert_eq!(one.receive(0, &f[..n], &mut [0u8; 8], &mut reply), Err(Error::Unexpected), "an answer to another exchange");
    let mut got = [0u8; 8];
    let t = two.receive(0, &f[..n], &mut got, &mut reply).unwrap();
    assert_eq!((t.whole, got[0], t.reply_len), (Some((1, 1)), b'k', ACK));
    // The device's acknowledgement ends the exchange at the node: nothing more to send, no wait left.
    server.receive(0, &reply, &mut req, &mut [0u8; ACK]).unwrap();
    assert_eq!((server.poll(0, b"k", &mut f), server.deadline()), (Ok(None), None));
}

#[test]
fn frames_are_checked_and_no_input_panics() {
    let part = |k: u8, index: u8, count: u8, len: usize| {
        let mut f = vec![k, 1, 0, 0, 0, index, count, 0, 0];
        f.extend(vec![0u8; len]);
        f
    };
    // What is taken: a full part, a short last part, a last part of the 64th.
    assert!(Frame::parse(&part(kind::REQUEST, 0, 2, PART)).is_ok());
    assert!(Frame::parse(&part(kind::ANSWER, 1, 2, 1)).is_ok());
    assert!(Frame::parse(&part(kind::REQUEST, 63, 64, PART)).is_ok());
    // What is not: no bytes, a short part that is not the last, one too long, an index at or beyond the count, a
    // count of 0 or of 65, exchange 0, an unknown kind, an acknowledgement of the wrong length.
    for bad in [part(kind::REQUEST, 0, 1, 0), part(kind::REQUEST, 0, 2, PART - 1), part(kind::REQUEST, 1, 2, PART + 1), part(kind::REQUEST, 2, 2, 5), part(kind::REQUEST, 0, 0, 5), part(kind::REQUEST, 64, 65, 5), part(0, 0, 1, 5), part(5, 0, 1, 5)] {
        assert_eq!(Frame::parse(&bad), Err(Error::Malformed), "{:?}", &bad[..HEAD]);
    }
    let mut zero = part(kind::REQUEST, 0, 1, 5);
    zero[1] = 0;
    assert_eq!(Frame::parse(&zero), Err(Error::Malformed));
    assert_eq!(Frame::parse(&[kind::REQUEST_ACK, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]), Err(Error::Malformed));
    assert_eq!(Frame::parse(&[kind::ANSWER_ACK, 1, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0]), Ok(Frame::Ack { answer: true, exchange: 1, held: 5 }));
    // A request larger than the node's buffer is refused, not written past it.
    let mut server = Server::new();
    assert_eq!(server.receive(0, &part(kind::REQUEST, 3, 4, 9), &mut [0u8; 2 * PART], &mut [0u8; ACK]), Err(Error::TooLarge));
    // A part that disagrees with the parts before it.
    let mut server = Server::new();
    let mut req = vec![0u8; STREAM_MAX];
    server.receive(0, &part(kind::REQUEST, 0, 3, PART), &mut req, &mut [0u8; ACK]).unwrap();
    assert_eq!(server.receive(0, &part(kind::REQUEST, 1, 4, PART), &mut req, &mut [0u8; ACK]), Err(Error::Unexpected));
    // A message longer than the whole: seen when the last part arrives.
    let mut server = Server::new();
    let mut liar = part(kind::REQUEST, 0, 1, 4);
    liar[7] = 5;
    assert_eq!(server.receive(0, &liar, &mut req, &mut [0u8; ACK]), Err(Error::Malformed));
    // The largest stream fits, one byte more does not.
    let p = Path::new();
    assert!(Call::new(1, 0, STREAM_MAX, p).is_ok() && Call::new(1, 0, STREAM_MAX + 1, p).is_err() && Call::new(1, 2, 1, p).is_err() && Call::new(0, 0, 1, p).is_err());
    assert_eq!(PARTS * PART, STREAM_MAX);

    // Random and half-random bytes into both ends, in every state: errors, never a panic or a write outside.
    let mut rng = Rng(0x9e3779b97f4a7c15);
    let mut server = Server::new();
    let mut call = Call::new(3, 10, 5000, Path::new()).unwrap();
    let (mut req, mut ans, mut reply, mut out) = (vec![0u8; STREAM_MAX], vec![0u8; STREAM_MAX], [0u8; ACK], [0u8; FRAME_MAX]);
    for i in 0..200_000u32 {
        let len = (rng.next() % (FRAME_MAX as u64 + 8)) as usize;
        let mut f: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if i % 2 == 0 && len >= HEAD {
            // Shaped like a frame, so the checks behind the kind byte are reached.
            f[0] = 1 + (rng.next() % 4) as u8;
            f[1..5].copy_from_slice(&(1 + (rng.next() % 4) as u32).to_le_bytes());
            f[6] = 1 + (rng.next() % 64) as u8;
            f[5] = (rng.next() % u64::from(f[6])) as u8;
        }
        let now = i64::from(i);
        if let Ok(t) = server.receive(now, &f, &mut req, &mut reply) {
            if t.whole.is_some() {
                let _ = server.answer(7, 3000);
            }
        }
        let _ = server.poll(now, &ans, &mut out);
        let _ = call.receive(now, &f, &mut ans, &mut reply);
        let _ = call.poll(now, &req, &mut out);
    }
}

/// The device's end by itself: one command at a time, a node that is gone, keepalives, what else the tunnel
/// carries, and datagrams that are not the node's.
#[test]
fn the_devices_end_of_a_session() {
    let (k_up, k_down) = ([1u8; 32], [2u8; 32]);
    let mut remote = Remote::new(Session::new(50, 10, k_up, k_down, (), 0));
    let mut node: Session<()> = Session::new(10, 50, k_down, k_up, (), 0);
    let (mut out, mut answer) = ([0u8; DATAGRAM_MAX], [0u8; 64]);
    // Nothing to send, and a buffer too short is refused before anything is written.
    assert_eq!(remote.send(0, &[], &mut out), Ok(None));
    assert_eq!(remote.send(0, &[], &mut out[..DATAGRAM_MAX - 1]), Err(remote::Error::Space));
    assert_eq!((remote.busy(), remote.deadline()), (false, KEEPALIVE_MS));
    // After 25 s of silence: one keepalive, which the node opens as one.
    let n = remote.send(KEEPALIVE_MS, &[], &mut out).unwrap().expect("a keepalive");
    let len = node.rx.open(KEEPALIVE_MS, &mut out[..n]).unwrap();
    assert_eq!(Inner::parse(&out[BODY..BODY + len]), Ok(Inner::Keepalive));
    assert_eq!((remote.send(KEEPALIVE_MS, &[], &mut out), remote.deadline()), (Ok(None), 2 * KEEPALIVE_MS));

    // One command at a time.
    let now = KEEPALIVE_MS + 1;
    remote.begin(3, 3).unwrap();
    assert_eq!((remote.begin(3, 3), remote.busy(), remote.exchanges()), (Err(remote::Error::Busy), true, 1));
    let n = remote.send(now, b"abc", &mut out).unwrap().unwrap();
    let len = node.rx.open(now, &mut out[..n]).unwrap();
    let Ok(Inner::Storage(frame)) = Inner::parse(&out[BODY..BODY + len]) else { panic!("not a storage record") };
    let (mut server, mut req, mut ack) = (Server::new(), [0u8; 16], [0u8; ACK]);
    assert_eq!(server.receive(now, frame, &mut req, &mut ack).unwrap().whole, Some((3, 3)));
    server.answer(2, 2).unwrap();

    // What the node sends back, each in a record: the acknowledgement, a control message, an IP packet, the
    // answer. A copy of each with one bit changed is dropped and changes nothing.
    let mut from_node = |plain: &[u8]| {
        let mut d = vec![0u8; plain.len() + OVERHEAD];
        d[BODY..BODY + plain.len()].copy_from_slice(plain);
        let n = node.seal(now, &mut d, plain.len()).unwrap();
        d.truncate(n);
        d
    };
    let storage = |f: &[u8]| [&[3u8][..], f].concat();
    let mut part = [0u8; FRAME_MAX];
    let pn = server.poll(now, b"ok", &mut part).unwrap().unwrap();
    let mut v4 = [0u8; 20];
    v4[0] = 0x45;
    v4[2..4].copy_from_slice(&20u16.to_be_bytes());
    for (plain, want) in [(storage(&ack), "none"), (vec![2, 0xa0], "control"), ([&[1u8][..], &v4].concat(), "ip"), (storage(&part[..pn]), "answer")] {
        let good = from_node(&plain);
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(matches!(remote.receive(now, &mut bad, &mut answer, &mut out), Err(remote::Error::Record(_))), "{want}");
        let mut d = good.clone();
        let r = remote.receive(now, &mut d, &mut answer, &mut out).unwrap();
        match (want, r.event) {
            ("none", Event::None) => assert_eq!(r.reply_len, 0),
            ("control", Event::Control(c)) => assert_eq!(c, [0xa0]),
            ("ip", Event::Ip(p)) => assert_eq!(p, v4),
            ("answer", Event::Answer { message: 2, total: 2 }) => assert!(r.reply_len > 0 && &answer[..2] == b"ok"),
            (w, e) => panic!("{w}: {e:?}"),
        }
        // The same datagram again is a replay.
        assert!(matches!(remote.receive(now, &mut good.clone(), &mut answer, &mut out), Err(remote::Error::Record(_))), "{want} again");
    }
    assert!(!remote.busy());

    // A node that is gone: the command ends with a timeout, and the next one begins a new exchange.
    remote.begin(1, 1).unwrap();
    let mut t = now;
    let end = loop {
        match remote.send(t, b"x", &mut out) {
            Ok(Some(_)) => {}
            Ok(None) => t = remote.deadline(),
            Err(e) => break e,
        }
    };
    assert_eq!((end, remote.busy()), (remote::Error::Link(Error::Timeout), false));
    assert_eq!(remote.path().window(), WINDOW_MIN);
    remote.path_changed();
    assert_eq!(remote.path(), Path::new());
    remote.begin(1, 1).unwrap();
    remote.abandon();
    remote.begin(1, 1).unwrap();
    assert_eq!(remote.exchanges(), 4);
}
