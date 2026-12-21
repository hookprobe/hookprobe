// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `Device` on a link that loses because it is full, alone and beside a second device. `wire.rs` loses at
//! random; here the way up carries a fixed number of bytes a millisecond, holds a short queue in front of
//! that, and drops what does not fit. Two devices put their datagrams into the same queue.
use ed25519_compact::{KeyPair, Seed};
use hpsf::BLOCK;
use hsp_client::{Client, Sent, Source, Upload};
use hsp_link::device::{Device, Error, OUT_MAX};
use hsp_link::remote::{self, Event};

mod common;
use common::{node, Counter, Node, BULK, MSG_MAX, WINDOW};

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

/// One direction of the link: `rate` bytes a millisecond, `queue` bytes waiting at most, then `delay` ms.
struct Pipe {
    rate: i64,
    queue: i64,
    delay: i64,
    /// When the last accepted datagram has left the queue, in microseconds.
    free_us: i64,
    flying: Vec<(i64, usize, Vec<u8>)>,
    carried: [usize; 2],
    dropped: [usize; 2],
}

impl Pipe {
    fn new(rate: i64, queue: i64, delay: i64) -> Pipe {
        Pipe { rate, queue, delay, free_us: 0, flying: vec![], carried: [0; 2], dropped: [0; 2] }
    }
    fn put(&mut self, now: i64, flow: usize, d: Vec<u8>) {
        let waiting = (self.free_us - now * 1000).max(0) * self.rate / 1000;
        if waiting + d.len() as i64 > self.queue {
            self.dropped[flow] += 1;
            return;
        }
        self.carried[flow] += 1;
        self.free_us = self.free_us.max(now * 1000) + d.len() as i64 * 1000 / self.rate;
        self.flying.push(((self.free_us + 999) / 1000 + self.delay, flow, d));
    }
    fn due(&mut self, now: i64, flow: usize) -> Vec<Vec<u8>> {
        let (mut due, mut i) = (vec![], 0);
        while i < self.flying.len() {
            if self.flying[i].0 <= now && self.flying[i].1 == flow {
                due.push(self.flying.remove(i).2);
            } else {
                i += 1;
            }
        }
        due
    }
    fn next(&self) -> i64 {
        self.flying.iter().map(|d| d.0).min().unwrap_or(i64::MAX)
    }
}

/// One device with its own node, sending one 1 MB file up from `start`.
struct Flow {
    node: Node,
    device: Device<'static>,
    upload: Upload<'static>,
    source: Chunks,
    msg: Vec<u8>,
    bulk: Vec<u8>,
    /// The command under way: its message's length and all its bytes. Empty: none.
    request: (usize, Vec<u8>),
    begun: bool,
    start: i64,
    done: Option<i64>,
    again: usize,
    rng: Counter,
}

impl Flow {
    fn new(n: u8, start: i64) -> Flow {
        let id: &'static KeyPair = Box::leak(Box::new(KeyPair::from_seed(Seed::new([n + 1; 32]))));
        let mut node = node();
        node.enrolled = Some(*id.pk);
        let keys = Box::leak(Box::new(node.keys.public()));
        let hashes: &'static mut [[u8; 32]] = Box::leak(vec![[0u8; 32]; 6].into_boxed_slice());
        let source = Chunks((0..6).map(|c| (0..40 * BLOCK).map(|i| (i as u8).wrapping_mul(29).wrapping_add(c).wrapping_add((i >> 11) as u8)).collect()).collect());
        Flow {
            node,
            device: Device::new(id, keys),
            upload: Upload::new(Client::new(1), 7, 0, WINDOW, b"manifest", hashes),
            source,
            msg: vec![0u8; 4096],
            bulk: vec![0u8; BULK],
            request: (0, vec![]),
            begun: false,
            start,
            done: None,
            again: 0,
            rng: Counter(n),
        }
    }

    /// Everything this device and its node do at `now`.
    fn turn(&mut self, me: usize, now: i64, up: &mut Pipe, down: &mut Pipe) {
        if now < self.start {
            return;
        }
        let (mut out, mut answer) = ([0u8; OUT_MAX], vec![0u8; MSG_MAX + BULK]);
        for d in up.due(now, me) {
            for back in self.node.datagram(now, &d) {
                down.put(now, me, back);
            }
        }
        for back in self.node.tick(now) {
            down.put(now, me, back);
        }
        for mut d in down.due(now, me) {
            let Ok(r) = self.device.receive(now, &mut d, &mut answer, &mut out) else { continue };
            let whole = matches!(r.event, Event::Answer { .. }).then(|| match r.event {
                Event::Answer { message, .. } => message,
                _ => 0,
            });
            if r.reply_len > 0 {
                up.put(now, me, out[..r.reply_len].to_vec());
            }
            if let Some(message) = whole {
                if let Sent::Done { generation } = self.upload.answer(&answer[..message]).unwrap() {
                    assert_eq!(generation, 1);
                    self.done = Some(now);
                }
                (self.request, self.begun) = ((0, vec![]), false);
            }
        }
        if self.done.is_none() && self.device.connected(now) && !self.device.busy() {
            if self.request.1.is_empty() {
                let s = self.upload.next(&mut self.source, &mut self.msg, &mut self.bulk).unwrap();
                self.request = (s.msg, [&self.msg[..s.msg], &self.bulk[..s.bulk]].concat());
            }
            self.device.begin(self.request.0, self.request.1.len()).unwrap();
            self.begun = true;
        }
        loop {
            let request: &[u8] = if self.begun { &self.request.1 } else { &[] };
            match self.device.send(now, &mut self.rng, request, &mut out) {
                Ok(Some(n)) => up.put(now, me, out[..n].to_vec()),
                Ok(None) => break,
                Err(Error::NodeSilent) => {}
                // The command timed out: the same bytes go again.
                Err(Error::Session(remote::Error::Link(hsp_link::Error::Timeout))) => {
                    self.again += 1;
                    self.begun = false;
                    break;
                }
                Err(e) => panic!("{e:?}"),
            }
        }
    }
}

struct Run {
    /// Each device's time from its start to its file being stored, ms.
    took: Vec<i64>,
    /// Datagrams the way up carried and dropped, per device.
    carried: Vec<usize>,
    dropped: Vec<usize>,
    again: usize,
}

/// `starts.len()` devices on one way up of `rate` bytes/ms with `queue` bytes of queue and `delay` ms each
/// way. The way down is ten times as wide and never full.
fn run(rate: i64, queue: i64, delay: i64, starts: &[i64]) -> Run {
    let (mut up, mut down) = (Pipe::new(rate, queue, delay), Pipe::new(rate * 10, i64::MAX / 4096, delay));
    let mut flows: Vec<Flow> = starts.iter().enumerate().map(|(i, s)| Flow::new(i as u8, *s)).collect();
    let mut now = 0;
    while flows.iter().any(|f| f.done.is_none()) {
        for (i, f) in flows.iter_mut().enumerate() {
            f.turn(i, now, &mut up, &mut down);
        }
        let mut next = up.next().min(down.next());
        for f in &flows {
            next = next.min(if now < f.start { f.start } else { f.device.deadline(now).min(f.node.deadline().unwrap_or(i64::MAX)) });
        }
        now = next.max(now + 1);
        assert!(now < 3_600_000, "an hour and not done");
    }
    Run {
        took: flows.iter().map(|f| f.done.unwrap() - f.start).collect(),
        carried: up.carried[..flows.len()].to_vec(),
        dropped: up.dropped[..flows.len()].to_vec(),
        again: flows.iter().map(|f| f.again).sum(),
    }
}

/// A way up: its name, bytes a millisecond, the queue in bytes, the delay each way in ms, and the time 1 MB
/// up alone must stay under (ms): about one and a half times what was measured on 2026-12-22.
const LINKS: [(&str, i64, i64, i64, i64); 3] = [
    ("1 Mbit/s up, 32 kB queue, 20 ms", 125, 32_000, 20, 14_000),
    ("10 Mbit/s up, 64 kB queue, 10 ms", 1_250, 64_000, 10, 2_000),
    ("10 Mbit/s up, 16 kB queue, 10 ms", 1_250, 16_000, 10, 3_600),
];

#[test]
fn one_device_on_a_link_that_is_full() {
    for (name, rate, queue, delay, limit) in LINKS {
        let r = run(rate, queue, delay, &[0]);
        assert!(r.took[0] <= limit, "{name}: {} ms", r.took[0]);
        assert_eq!(r.again, 0, "{name}: no command times out");
        // A queue that holds a whole window's worth is not overrun: the window leaves at the path's pace.
        if queue >= 64_000 {
            assert!(r.dropped[0] <= 8, "{name}: {} dropped", r.dropped[0]);
        }
        // The window finds the link's rate: under a tenth of what is sent falls out of the queue.
        assert!(r.dropped[0] * 10 <= r.carried[0], "{name}: {} dropped of {}", r.dropped[0], r.carried[0] + r.dropped[0]);
        // What the link could carry at best: every byte once, at its rate.
        let ideal = r.carried[0] as i64 * 1_400 / rate;
        println!("{name}: alone {} ms; {} datagrams carried, {} dropped, {} commands sent again; the link's own time about {ideal} ms", r.took[0], r.carried[0], r.dropped[0], r.again);
    }
}

#[test]
fn two_devices_share_a_link_that_is_full() {
    for (name, rate, queue, delay, _) in LINKS {
        let alone = run(rate, queue, delay, &[0]).took[0];
        let r = run(rate, queue, delay, &[0, 0]);
        // Two files take about twice one file's time, and neither device starves the other.
        let (slow, fast) = (r.took[0].max(r.took[1]), r.took[0].min(r.took[1]));
        assert!(slow <= alone * 5 / 2, "{name}: {slow} ms together, {alone} ms alone");
        assert!(slow * 2 <= fast * 3, "{name}: {fast} and {slow} ms");
        assert_eq!(r.again, 0, "{name}: no command times out");
        println!("{name}: together {} and {} ms (alone {alone}); dropped {} and {} of {} and {}; {} commands sent again", r.took[0], r.took[1], r.dropped[0], r.dropped[1], r.carried[0] + r.dropped[0], r.carried[1] + r.dropped[1], r.again);
        // The second starts when the first is a third of the way.
        let r = run(rate, queue, delay, &[0, alone / 3]);
        assert!(r.took[0].max(r.took[1]) <= alone * 5 / 2, "{name}: {:?} ms, {alone} ms alone", r.took);
        assert_eq!(r.again, 0, "{name}: no command times out");
        println!("{name}: second starts at {} ms: first {} ms, second {} ms; dropped {} and {}; {} commands sent again", alone / 3, r.took[0], r.took[1], r.dropped[0], r.dropped[1], r.again);
    }
}
