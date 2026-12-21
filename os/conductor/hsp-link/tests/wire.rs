// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `Device` and `hsp-client` over a link that takes time: every datagram arrives a delay later, the delay
//! varies (so datagrams overtake each other), some are lost and some arrive twice. The earlier lossy tests
//! deliver at once; a real link does not, and a late datagram can meet a state that has moved on.
use ed25519_compact::{KeyPair, Seed};
use hpsf::BLOCK;
use hsp_client::{Client, Download, Got, Sent, Source, Upload};
use hsp_link::device::{Device, Error, OUT_MAX};
use hsp_link::remote::{self, Event};

mod common;
use common::{node, Counter, Lossy, Node, BULK, MSG_MAX, WINDOW};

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

/// A link's character: one-way delay from `delay` to `delay + jitter` ms, `lost` in 16 lost, `twice` in 16
/// delivered a second time a little later.
#[derive(Clone, Copy)]
struct Profile {
    name: &'static str,
    delay: i64,
    jitter: i64,
    lost: u32,
    twice: u32,
    /// The mean time for 1 MB up must stay under this (ms): about twice what was measured on 2026-12-20.
    limit: i64,
}

struct Wire {
    p: Profile,
    loss: Lossy,
    dice: u32,
    /// Datagrams on their way: when they arrive, and the bytes.
    up: Vec<(i64, Vec<u8>)>,
    down: Vec<(i64, Vec<u8>)>,
    /// The latest arrival handed out in each direction.
    last_up: i64,
    last_down: i64,
    now: i64,
    rng: Counter,
    again: usize,
    silent: usize,
}

impl Wire {
    fn new(p: Profile, seed: u32) -> Wire {
        Wire { p, loss: Lossy::new(seed, p.lost), dice: seed.wrapping_mul(2_654_435_761), up: vec![], down: vec![], last_up: 0, last_down: 0, now: 0, rng: Counter(seed as u8), again: 0, silent: 0 }
    }
    fn roll(&mut self, n: u32) -> u32 {
        self.dice = self.dice.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (self.dice >> 16) % n.max(1)
    }
    fn put(&mut self, up: bool, d: Vec<u8>) {
        if self.loss.loses() {
            return;
        }
        // The delay varies, but a link keeps the order of what it carries; one datagram in 16 overtakes.
        let mut at = self.now + self.p.delay + i64::from(self.roll(self.p.jitter as u32 + 1));
        let last = if up { &mut self.last_up } else { &mut self.last_down };
        if self.dice >> 28 != 0 {
            at = at.max(*last);
        }
        *last = at.max(*last);
        if self.roll(16) < self.p.twice {
            let later = at + 1 + i64::from(self.roll(20));
            (if up { &mut self.up } else { &mut self.down }).push((later, d.clone()));
        }
        (if up { &mut self.up } else { &mut self.down }).push((at, d));
    }
    fn due(queue: &mut Vec<(i64, Vec<u8>)>, now: i64) -> Vec<Vec<u8>> {
        let mut due: Vec<(i64, Vec<u8>)> = vec![];
        let mut i = 0;
        while i < queue.len() {
            if queue[i].0 <= now {
                due.push(queue.remove(i));
            } else {
                i += 1;
            }
        }
        due.sort_by_key(|d| d.0);
        due.into_iter().map(|d| d.1).collect()
    }

    /// Everything that happens at `now`, then the clock moves to what happens next.
    fn turn(&mut self, node: &mut Node, device: &mut Device, request: &[u8], answer: &mut [u8]) -> Result<Option<(usize, usize)>, Error> {
        let (mut out, mut whole) = ([0u8; OUT_MAX], None);
        for d in Self::due(&mut self.up, self.now) {
            for back in node.datagram(self.now, &d) {
                self.put(false, back);
            }
        }
        for back in node.tick(self.now) {
            self.put(false, back);
        }
        for mut d in Self::due(&mut self.down, self.now) {
            let Ok(r) = device.receive(self.now, &mut d, answer, &mut out) else { continue };
            if let Event::Answer { message, total } = r.event {
                whole = Some((message, total));
            }
            if r.reply_len > 0 {
                self.put(true, out[..r.reply_len].to_vec());
            }
        }
        let sent = loop {
            match device.send(self.now, &mut self.rng, request, &mut out) {
                Ok(Some(n)) => self.put(true, out[..n].to_vec()),
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        sent.map(|()| whole)
    }

    /// Move the clock to what happens next: an arrival, or a timer of either end.
    fn wait(&mut self, node: &Node, device: &Device) {
        let arrival = self.up.iter().chain(&self.down).map(|d| d.0).min().unwrap_or(i64::MAX);
        self.now = device.deadline(self.now).min(node.deadline().unwrap_or(i64::MAX)).min(arrival).max(self.now + 1);
    }

    fn idle(&mut self, node: &mut Node, device: &mut Device, until: impl Fn(&Device, i64) -> bool) {
        let (mut scratch, began) = (vec![0u8; MSG_MAX + BULK], self.now);
        loop {
            match self.turn(node, device, &[], &mut scratch) {
                Ok(_) => {}
                Err(Error::NodeSilent) => self.silent += 1,
                Err(e) => panic!("{e:?}"),
            }
            if until(device, self.now) {
                break;
            }
            self.wait(node, device);
            assert!(self.now - began < 90_000_000, "25 hours and not there");
        }
    }

    /// One command to its answer; one that times out is sent again, the same bytes.
    fn command(&mut self, node: &mut Node, device: &mut Device, msg: &[u8], bulk: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (request, mut answer, began) = ([msg, bulk].concat(), vec![0u8; MSG_MAX + BULK], self.now);
        loop {
            self.idle(node, device, |d, now| d.connected(now) && !d.busy());
            device.begin(msg.len(), request.len()).unwrap();
            loop {
                assert!(self.now - began < 600_000, "ten minutes on one command");
                match self.turn(node, device, &request, &mut answer) {
                    Ok(Some((message, total))) => return (answer[..message].to_vec(), answer[message..total].to_vec()),
                    Ok(None) => {}
                    Err(Error::NodeSilent) => self.silent += 1,
                    Err(Error::Session(remote::Error::Link(hsp_link::Error::Timeout))) => {
                        self.again += 1;
                        break;
                    }
                    Err(e) => panic!("{e:?}"),
                }
                self.wait(node, device);
            }
        }
    }
}

/// Open, a 1 MB file up, the renewal, the file back. (open ms, upload ms, download ms, commands sent again)
fn backup(p: Profile, seed: u32) -> (i64, i64, i64, usize) {
    let id = KeyPair::from_seed(Seed::new([1; 32]));
    let mut node = node();
    node.enrolled = Some(*id.pk);
    let keys = node.keys.public();
    let mut device = Device::new(&id, &keys);
    let mut wire = Wire::new(p, seed);
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; BULK]);

    wire.idle(&mut node, &mut device, |d, now| d.connected(now));
    let open = wire.now;
    // Idle until a second before the next session is due, so the renewal falls into the upload.
    let renew_at = device.session().unwrap().session().renew_at();
    wire.idle(&mut node, &mut device, |_, now| now >= renew_at - 1_000);

    let src = Chunks((0..6).map(|c| (0..40 * BLOCK).map(|i| (i as u8).wrapping_mul(29).wrapping_add(c).wrapping_add((i >> 11) as u8)).collect()).collect());
    let mut source = Chunks(src.0.clone());
    let mut hashes = vec![[0u8; 32]; 6];
    let mut upload = Upload::new(Client::new(1), 7, 0, WINDOW, b"manifest", &mut hashes);
    let began = wire.now;
    let generation = loop {
        let s = upload.next(&mut source, &mut msg, &mut bulk).unwrap();
        let (answer, _) = wire.command(&mut node, &mut device, &msg[..s.msg], &bulk[..s.bulk]);
        if let Sent::Done { generation } = upload.answer(&answer).unwrap() {
            break generation;
        }
    };
    let up = wire.now - began;
    assert_eq!(generation, 1, "{}", p.name);

    let began = wire.now;
    let mut download = Download::new(upload.client(), 7, WINDOW);
    let mut chunks: Vec<Vec<u8>> = vec![];
    while let Some(s) = download.next(&mut msg).unwrap() {
        let (answer, data) = wire.command(&mut node, &mut device, &msg[..s.msg], &[]);
        if let Got::Part { at, .. } = download.answer(&answer, &data).unwrap() {
            if at == 0 {
                chunks.push(vec![]);
            }
            chunks.last_mut().unwrap().extend(&data);
        }
    }
    let down = wire.now - began;
    assert!(chunks == src.0, "{}", p.name);
    wire.idle(&mut node, &mut device, |d, _| d.sessions() >= 2);
    (open, up, down, wire.again)
}

#[test]
fn a_backup_over_links_that_take_time_lose_repeat_and_reorder() {
    let profiles = [
        Profile { name: "wired LAN, 1 ms each way", delay: 1, jitter: 0, lost: 0, twice: 0, limit: 150 },
        Profile { name: "home Wi-Fi, 3 to 8 ms, 1 in 16 lost", delay: 3, jitter: 5, lost: 1, twice: 0, limit: 3_000 },
        Profile { name: "mobile, 40 to 90 ms, 1 in 16 lost, 1 in 16 twice", delay: 40, jitter: 50, lost: 1, twice: 1, limit: 16_000 },
        Profile { name: "bad mobile, 150 to 400 ms, 1 in 8 lost, 1 in 8 twice", delay: 150, jitter: 250, lost: 2, twice: 2, limit: 110_000 },
    ];
    for p in profiles {
        let (mut open, mut up, mut down, mut again, mut sum) = (0, 0, 0, 0, (0, 0));
        for seed in 1..=8 {
            let r = backup(p, seed);
            (open, up, down, again) = (open.max(r.0), up.max(r.1), down.max(r.2), again + r.3);
            sum = (sum.0 + r.1, sum.1 + r.2);
        }
        assert!(sum.0 / 8 <= p.limit, "{}: 1 MB up took {} ms on average", p.name, sum.0 / 8);
        println!("{}: of 8 runs: slowest open {open} ms; 1 MB up mean {} ms, slowest {up} ms; back mean {} ms, slowest {down} ms; {again} commands sent again", p.name, sum.0 / 8, sum.1 / 8);
    }
}
