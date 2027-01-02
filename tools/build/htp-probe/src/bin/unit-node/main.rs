// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! unit-node: plays the node for the skeleton of a sensor unit's firmware (`unit-firmware`, backlog B-2), and fails if the
//! firmware does not do what it is for. Bench only, with the TEST keys of `hal::sensorsvc`.
//!
//! ```text
//! unit-node key FILE                     writes the TEST node's public keys, which the emulated firmware carries
//! unit-node run FIRMWARE CONSOLE [QEMU]  runs the firmware in QEMU, plays the scenes, prints what it measured
//! unit-node update FIRMWARE CONSOLE      runs the firmware with slots, and offers it a good image and a changed one
//! unit-node sign FILE                    signs made-up images with new TEST keys, for the program `sign-zynq`
//! unit-node measure PROGRAM CONSOLE      runs `sign-zynq` or `boot-zynq` in QEMU and prints what it says
//! ```
//!
//! The scenes: the first call gets no answer; the second does; forged datagrams arrive; the node goes deaf and is called
//! again; the unit hangs and starts again; the node tells it to start again.

use hal::sensorsvc::{STREAM, TEST_SETUP};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{htp_hs, htp_rec, HsReasm, RecordRx, RecordTx, RekeyPolicy, ResponderRandomness, ResponderStatic};
use sensor_command::{encode, Issuer, Order, MAX_COMMAND};
use sensor_ingest::{Body, Detail, Ingest, Limits, Reason, TimeSource, UpdateState, Verdict};
use std::io::{Read, Write};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};
use unit_firmware::{frame, DATAGRAM_MAX};

#[cfg(test)]
mod tests;

struct OsEntropy;
impl EntropySource for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::getrandom(out).map_err(|_| EntropyError::Unavailable)
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

fn keys() -> ResponderStatic {
    let [x, d, z] = &TEST_SETUP.node;
    ResponderStatic::from_seeds(x, d, z)
}
fn public() -> Vec<u8> {
    let p = keys().public();
    [&p.x_pk()[..], p.k_ek_bytes()].concat()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scene {
    /// The first call is not answered.
    Away,
    /// Records, each heartbeat answered with the time.
    Here,
    /// Deaf, and the channel forgotten, until the unit calls again.
    Deaf,
    /// Records again, those that waited in lists.
    Back,
    /// Told to test itself, which hangs the bench's firmware.
    Hanging,
    /// Told to start again.
    Restarting,
    /// Offered an image, and told to start again once it has it. Not one of the scenes of `run`.
    Updating,
    Done,
}

struct Channel {
    tx: RecordTx,
    rx: RecordRx,
    own: u32,
    unit: u32,
    /// Records taken over it.
    taken: u32,
    /// The node's own clock began when it was opened, as if the node had started again.
    since_us: u64,
}

struct Node {
    keys: ResponderStatic,
    parts: HsReasm,
    parts_of: u32,
    channel: Option<Channel>,
    table: Ingest<1>,
    issuer: Issuer,
    scene: Scene,
    calls: u32,
    lists: u32,
    not_opened: u32,
    /// Each boot the unit reported, with the reason.
    boots: Vec<(u32, Reason)>,
    /// A stated time that did not hold the node's own.
    wrong_times: u32,
    /// How many stated the node's own clock.
    node_times: u32,
    /// The image on offer: its version counter, its bytes and what the offer says of them.
    image: (u32, Vec<u8>, [u8; 32]),
    /// It is offered with the next record, and not in its turn.
    offer_now: bool,
    /// The one after it.
    next: Option<(u32, Vec<u8>, [u8; 32])>,
    /// What the unit said of them.
    updates: Vec<(UpdateState, u32)>,
}

/// Common time in the bench is this much after the node's clock.
const WALL_US: u64 = 1_800_000_000_000_000;

impl Node {
    fn new() -> Node {
        let limits = Limits { max_record: 320, rate_per_s: 5_000, burst: 5_000, heartbeat_limit_us: 60_000_000, max_time_uncertainty_us: 50_000 };
        let mut table = Ingest::new(limits).expect("the limits");
        assert!(table.enroll(0, TEST_SETUP.key_ref, Some(TEST_SETUP.measurement), 0));
        Node {
            keys: keys(),
            parts: HsReasm::new(),
            parts_of: 0,
            channel: None,
            table,
            issuer: Issuer::new(TEST_SETUP.key_ref),
            scene: Scene::Away,
            calls: 0,
            lists: 0,
            not_opened: 0,
            boots: Vec::new(),
            wrong_times: 0,
            node_times: 0,
            image: (0, Vec::new(), [0; 32]),
            offer_now: false,
            next: None,
            updates: Vec::new(),
        }
    }

    /// One datagram from the unit; the datagrams to send back.
    fn on_datagram(&mut self, d: &[u8], now_us: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        if let Some((htp_hs::INIT, from, _, part)) = htp_hs::parse(d) {
            if from != self.parts_of {
                self.parts.reset();
                self.parts_of = from;
            }
            if let Ok(Some(_)) = self.parts.feed(part) {
                self.called(from, now_us, &mut out);
                self.parts.reset();
            }
        } else {
            self.record(d, now_us, &mut out);
        }
        out
    }

    fn called(&mut self, from: u32, now_us: u64, out: &mut Vec<Vec<u8>>) {
        self.calls += 1;
        match self.scene {
            Scene::Away => return self.scene = Scene::Here,
            Scene::Deaf => self.scene = Scene::Back,
            _ => {}
        }
        let asked = htp_noise::responder_read_msg1_with(&self.keys, |key| *key == TEST_SETUP.unit, self.parts.message()).expect("the enrolled unit's call");
        let random = ResponderRandomness::from_entropy(&mut OsEntropy).expect("random numbers");
        let own = u32::from_le_bytes(OsEntropy.fill_32().expect("random numbers")[..4].try_into().unwrap());
        let (answer, session) = htp_noise::responder_write_msg2(asked, &random, &[]).expect("an answer");
        // somebody else's answer first: it must not cost the unit the genuine one
        let mut forged = answer.as_slice().to_vec();
        *forged.last_mut().unwrap() ^= 1;
        for message in [&forged, answer.as_slice()] {
            htp_hs::chunk(htp_hs::RESPONSE, from, Some(own), message, |d| {
                out.push(d.to_vec());
                true
            });
        }
        let rx = session.recv.into_record_rx();
        self.channel = Some(Channel { tx: RecordTx::new(session.send, 0, RekeyPolicy::DEFAULT), rx, own, unit: from, taken: 0, since_us: now_us });
    }

    fn record(&mut self, d: &[u8], now_us: u64, out: &mut Vec<Vec<u8>>) {
        if self.scene == Scene::Deaf {
            return;
        }
        let Some(c) = &mut self.channel else { return self.not_opened += 1 };
        let mut plain = [0u8; htp_rec::BODY_MAX];
        let n = match htp_rec::open_rx(&mut c.rx, c.own, d, &mut plain, 0) {
            Ok((STREAM, n)) => n,
            Ok((IMAGE_STREAM, n)) => {
                let (mut block, mut sealed) = ([0u8; htp_rec::BODY_MAX], [0u8; DATAGRAM_MAX]);
                let (_, image, measurement) = &self.image;
                let Some(n) = image_fetch::serve(&plain[..n], measurement, image, &mut block) else { return };
                let n = htp_rec::seal_tx(&mut c.tx, c.unit, IMAGE_STREAM, &block[..n], &mut sealed, 0).expect("a sealed block");
                return out.push(sealed[..n].to_vec());
            }
            _ => return self.not_opened += 1,
        };
        let Verdict::Accepted(a) = self.table.on_record(0, &plain[..n], now_us) else { return };
        c.taken += 1;
        let (taken, header) = (c.taken, a.record.header);
        // a second more, since the node's own time is never zero
        let own_us = now_us - c.since_us + 1_000_000;
        if let (Some(wall), Some(within)) = (header.time.wall_us, header.time.uncertainty_us) {
            let own = header.time.source == TimeSource::Node;
            self.node_times += own as u32;
            self.wrong_times += (wall.abs_diff(if own { own_us } else { WALL_US + now_us }) > within as u64) as u32;
        }
        let boot = header.boot;
        let mut order = None;
        match a.record.body {
            Body::Boot(b) if self.boots.last() != Some(&(boot, b.reason)) => {
                self.boots.push((boot, b.reason));
                match (self.scene, b.reason) {
                    (Scene::Hanging, _) => {
                        self.scene = Scene::Restarting;
                        order = Some(Order::Restart);
                    }
                    (Scene::Restarting, _) => self.scene = Scene::Done,
                    _ => {}
                }
            }
            Body::Heartbeat(_) => {
                // a node that knows the date while it updates a unit, and one that does not otherwise
                let (wall_us, uncertainty_us, source) = match self.scene {
                    Scene::Updating => (WALL_US + now_us, 1_000, TimeSource::Sntp),
                    _ => (own_us, 1_000, TimeSource::Node),
                };
                order = Some(Order::Time { echo_seq: header.seq, wall_us, uncertainty_us, source })
            }
            Body::Update(u) => {
                self.updates.push((u.state, u.version_counter));
                match (self.scene, u.state) {
                    (Scene::Updating, UpdateState::Verifying) => order = Some(Order::Restart),
                    (Scene::Updating, UpdateState::Kept | UpdateState::RefusedSignature) => match self.next.take() {
                        Some(next) => self.image = next,
                        None => self.scene = Scene::Done,
                    },
                    _ => {}
                }
            }
            Body::Observation(o) if matches!(o.detail, Detail::Bursts { .. }) => self.lists += 1,
            _ => {}
        }
        match self.scene {
            // again and again, as a node does that cannot know whether the first offer arrived, and not before the unit has said
            // which image it runs and what became of the last one
            Scene::Updating if order.is_none() && (taken % 20 == 5 || self.offer_now) && self.image.0 > 0 => {
                self.offer_now = false;
                let (version_counter, image, measurement) = &self.image;
                order = Some(Order::OfferUpdate { version_counter: *version_counter, length: image.len() as u32, measurement: *measurement });
            }
            Scene::Here if taken == 10 => {
                // a record of the unit's sent back to it, one with a bit changed, and noise
                let mut changed = d.to_vec();
                changed[htp_rec::HEADER + 9] ^= 1;
                out.extend([d.to_vec(), changed, vec![0x5A; 200]]);
            }
            Scene::Here if taken >= 60 => {
                self.scene = Scene::Deaf;
                self.channel = None;
                return;
            }
            Scene::Back if taken >= 60 && self.lists > 0 => {
                self.scene = Scene::Hanging;
                order = Some(Order::SelfTest);
            }
            _ => {}
        }
        if let (Some(order), Some(c)) = (order, &mut self.channel) {
            let (mut plain, mut sealed) = ([0u8; MAX_COMMAND], [0u8; 256]);
            let command = self.issuer.command(boot, order).expect("a number for the command");
            let n = encode(&command, &mut plain).expect("a command");
            let n = htp_rec::seal_tx(&mut c.tx, c.unit, STREAM, &plain[..n], &mut sealed, 0).expect("a sealed command");
            out.push(sealed[..n].to_vec());
        }
    }

    /// What a run of `update` has to have done. That a trial began may be overtaken by how it ended.
    fn check_update(&self) -> Result<(), String> {
        use UpdateState::*;
        let mut told = self.updates.clone();
        told.retain(|t| t.0 != Trial);
        told.dedup();
        let boots = [(1, Reason::PowerOn), (2, Reason::Commanded), (3, Reason::Commanded)];
        let expected = [(Offered, 2), (Verifying, 2), (Kept, 2), (Offered, 3), (Verifying, 3), (RefusedSignature, 3)];
        if self.scene == Scene::Done && self.boots == boots && told == expected && self.not_opened == 0 {
            Ok(())
        } else {
            Err(format!("not the update that was expected: {told:?} {}", self.line()))
        }
    }

    /// What every run has to have done, whatever the speed of its parts.
    fn check(&self) -> Result<(), String> {
        let s = self.table.stats(0);
        let boots = [(1, Reason::PowerOn), (2, Reason::Watchdog), (3, Reason::Commanded)];
        let wrong = [
            (self.scene != Scene::Done, "the scenes did not end"),
            (self.boots != boots, "the boots and their reasons"),
            (self.lists == 0, "no list of bursts after the break"),
            (self.not_opened != 0, "a record that did not open"),
            (s.malformed + s.over_size + s.over_rate + s.wrong_sensor + s.replayed != 0, "a record the table refused"),
        ];
        match wrong.iter().find(|(bad, _)| *bad) {
            Some((_, why)) => Err(format!("{why}: {}", self.line())),
            None => Ok(()),
        }
    }

    fn line(&self) -> String {
        let s = self.table.stats(0);
        format!(
            "scene={:?} calls={} accepted={} missing={} lists={} not_opened={} boots={:?}",
            self.scene, self.calls, s.accepted, s.missing, self.lists, self.not_opened, self.boots
        )
    }
}

fn run(firmware: &str, console: &str, qemu: &str, mut node: Node, check: fn(&Node) -> Result<(), String>) -> Result<(), String> {
    let serial = format!("file:{console}");
    let mut vm = Command::new(qemu)
        .args(["-M", "xilinx-zynq-a9", "-m", "64M", "-display", "none", "-monitor", "none", "-icount", "shift=0"])
        .args(["-serial", "stdio", "-serial", &serial, "-kernel", firmware])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{qemu}: {e}"))?;
    let (mut to, mut from) = (vm.stdin.take().unwrap(), vm.stdout.take().unwrap());
    let (send, arrived) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = [0u8; 4096];
        while let Ok(n @ 1..) = from.read(&mut b) {
            if send.send(b[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    let (mut line, began) = (frame::Receiver::<DATAGRAM_MAX>::new(), Instant::now());
    let limit = Duration::from_secs(60);
    while node.scene != Scene::Done && began.elapsed() < limit {
        let Ok(bytes) = arrived.recv_timeout(Duration::from_secs(20)) else { break };
        for b in bytes {
            let Some(d) = line.byte(b) else { continue };
            for answer in node.on_datagram(d, began.elapsed().as_micros() as u64) {
                let mut framed = Vec::new();
                frame::send(&answer, |b| framed.push(b));
                to.write_all(&framed).and_then(|()| to.flush()).map_err(|e| format!("the serial line: {e}"))?;
            }
        }
    }
    let _ = vm.kill();
    let _ = vm.wait();
    print!("{}", std::fs::read_to_string(console).unwrap_or_default());
    println!("NODE {}", node.line());
    check(&node)
}

#[path = "../../../unit-firmware/src/zynq/signed.rs"]
#[cfg_attr(not(test), allow(dead_code))]
mod signed;
#[path = "../../../unit-firmware/src/zynq/test_keys.rs"]
#[cfg_attr(not(test), allow(dead_code))]
mod carried;
use carried::IMAGE_STREAM;

#[path = "../../../unit-firmware/src/zynq/scenes.rs"]
#[cfg_attr(not(test), allow(dead_code))]
mod scenes;

/// Offers image 2, and after it image 3 with one bit changed.
fn updating() -> Node {
    let image = |i: usize, change: u8| {
        let mut slot = [0; scenes::SLOT];
        scenes::put(&mut slot, i);
        slot[scenes::SLOT - 1] ^= change;
        (i as u32, slot.to_vec(), boot_abi::sha256::digest(&slot))
    };
    Node { scene: Scene::Updating, image: image(2, 0), next: Some(image(3, 1)), ..Node::new() }
}

fn sign(file: &str) -> Result<(), String> {
    use fips205::traits::{SerDes, Signer};
    let ed = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(OsEntropy.fill_32().map_err(|_| "no random numbers")?));
    let (slh_public, slh) = fips205::slh_dsa_sha2_128s::try_keygen()?;
    let mut out = [&ed.pk[..], &slh_public.into_bytes()].concat();
    for i in 0..signed::IMAGES {
        let message = signed::message(i);
        out.extend_from_slice(&ed.sk.sign(message, None)[..]);
        out.extend_from_slice(&slh.try_sign(&message, boot_abi::SIG_CTX, false)?);
    }
    std::fs::write(file, out).map_err(|e| format!("{file}: {e}"))
}

fn measure(program: &str, console: &str) -> Result<(), String> {
    let _ = std::fs::remove_file(console);
    let mut vm = Command::new("qemu-system-arm")
        .args(["-M", "xilinx-zynq-a9", "-m", "64M", "-display", "none", "-monitor", "none", "-icount", "shift=0"])
        .args(["-serial", "null", "-serial", &format!("file:{console}"), "-kernel", program])
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("qemu-system-arm: {e}"))?;
    let began = Instant::now();
    let mut said = String::new();
    while !said.contains("done 1") && began.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(50));
        said = std::fs::read_to_string(console).unwrap_or_default();
    }
    let _ = vm.kill();
    let _ = vm.wait();
    print!("{said}");
    let value = |name: &str| said.lines().find_map(|l| l.strip_prefix(name)?.trim().parse::<u64>().ok());
    let expected = value("expected ").ok_or("the program did not end")?;
    if value("accepted ") == Some(expected) && value("refused ") == Some(expected) {
        Ok(())
    } else {
        Err("something did not end as it should: see the lines above".into())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["key", file] => std::fs::write(file, public()).map_err(|e| format!("{file}: {e}")),
        ["run", firmware, console] => run(firmware, console, "qemu-system-arm", Node::new(), Node::check),
        ["update", firmware, console] => run(firmware, console, "qemu-system-arm", updating(), Node::check_update),
        ["run", firmware, console, qemu] => run(firmware, console, qemu, Node::new(), Node::check),
        ["sign", file] => sign(file),
        ["measure", program, console] => measure(program, console),
        _ => Err("unit-node key FILE | run FIRMWARE CONSOLE [QEMU] | update FIRMWARE CONSOLE | sign FILE | measure PROGRAM CONSOLE".into()),
    };
    match done {
        Ok(()) => {
            println!("PASS");
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("FAIL {e}");
            ExitCode::FAILURE
        }
    }
}
