// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One object up to a node's storage service and back, over a real UDP socket, timed.
//!
//! The protocol is the device's own library, unchanged: [`hsp_link::device::Device`] keeps the session and
//! carries each command, [`hsp_client::Upload`] and [`hsp_client::Download`] make the commands. This file is
//! the shell around them a client application would have: a socket, a clock, and the one rule for a command
//! that times out (send the same message again). What it adds is counting.
//!
//! The object is a pattern made from its offsets, checked byte for byte when it comes back. It is not sealed:
//! this measures the link and the node, and stores nothing of anyone's.
use hsp_client::{Client, Download, Got, Sent, Source, Upload, BLOCK, MAX_CHUNK_BLOCKS};
use hsp_link::device::{Device, Error as DeviceError, OUT_MAX};
use hsp_link::remote::{self, Event};
use hsp_link::STREAM_MAX;
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_wire::control::Message;
use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// The largest control message a command of this tool has.
pub const MSG_MAX: usize = 1400;
/// The most blocks one command can carry: the message and its blocks are one stream of the link layer.
pub const WINDOW_MAX: u32 = ((STREAM_MAX - MSG_MAX) / BLOCK) as u32;

/// The operating system's random numbers (`/dev/urandom`); a failure fails the call.
pub struct OsEntropy(std::fs::File);
impl OsEntropy {
    pub fn open() -> Result<OsEntropy, String> {
        std::fs::File::open("/dev/urandom").map(OsEntropy).map_err(|e| format!("/dev/urandom: {e}"))
    }
}
impl EntropySource for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        self.0.read_exact(out).map_err(|_| EntropyError::Unavailable)
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        self.fill(&mut a)?;
        self.fill(&mut b)?;
        if a == b || a == [0u8; 32] {
            return Err(EntropyError::HealthCheckFailed);
        }
        Ok(())
    }
}

/// The socket to one node, and the device's clock.
pub struct Udp {
    sock: UdpSocket,
    node: SocketAddr,
    t0: Instant,
    /// Datagrams and bytes handed to the socket, and taken from it (from the node only).
    pub sent: u64,
    pub sent_bytes: u64,
    pub received: u64,
    pub received_bytes: u64,
}

impl Udp {
    pub fn open(node: SocketAddr) -> Result<Udp, String> {
        let bind = if node.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = UdpSocket::bind(bind).map_err(|e| format!("socket: {e}"))?;
        Ok(Udp { sock, node, t0: Instant::now(), sent: 0, sent_bytes: 0, received: 0, received_bytes: 0 })
    }
    /// Milliseconds, starting well above zero.
    pub fn now(&self) -> i64 {
        1_000_000 + self.t0.elapsed().as_millis() as i64
    }
    fn send(&mut self, d: &[u8]) {
        if self.sock.send_to(d, self.node).is_ok() {
            self.sent += 1;
            self.sent_bytes += d.len() as u64;
        }
    }
    /// One datagram from the node, waiting at most `ms`.
    fn recv(&mut self, buf: &mut [u8], ms: i64) -> Option<usize> {
        let _ = self.sock.set_read_timeout(Some(Duration::from_millis(ms.clamp(1, 60_000) as u64)));
        match self.sock.recv_from(buf) {
            Ok((n, from)) if from == self.node => {
                self.received += 1;
                self.received_bytes += n as u64;
                Some(n)
            }
            _ => None,
        }
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

/// The key file of `htp-probe`: `seed=`, `node_x25519=`, `node_mlkem768=`, hex, one a line.
pub fn key_file(path: &str) -> Result<([u8; 32], [u8; 32], Vec<u8>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let (mut seed, mut x, mut ek) = (None, None, None);
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = unhex(v).ok_or_else(|| format!("{path}: {k} is not hex"))?;
        match k.trim() {
            "seed" => seed = Some(v),
            "node_x25519" => x = Some(v),
            "node_mlkem768" => ek = Some(v),
            _ => {}
        }
    }
    let seed = seed.and_then(|s| <[u8; 32]>::try_from(s).ok()).ok_or_else(|| format!("{path}: no 32-byte seed"))?;
    let x = x.and_then(|x| <[u8; 32]>::try_from(x).ok()).ok_or_else(|| format!("{path}: no node keys (pair first)"))?;
    Ok((seed, x, ek.ok_or_else(|| format!("{path}: no node keys (pair first)"))?))
}

/// The pattern: block `block` of the object, different in every block and in every run of `seed`.
fn pattern(seed: u64, block: u64, out: &mut [u8]) {
    let mut x = seed ^ block.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x2545_f491_4f6c_dd1d;
    for w in out.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        w.copy_from_slice(&x.to_le_bytes()[..w.len()]);
    }
}

struct Pattern {
    seed: u64,
    blocks: u64,
    chunk: u32,
}
impl Pattern {
    fn chunks(&self) -> usize {
        self.blocks.div_ceil(u64::from(self.chunk)) as usize
    }
}
impl Source for Pattern {
    fn blocks(&self, index: u16) -> u32 {
        (self.blocks - u64::from(index) * u64::from(self.chunk)).min(u64::from(self.chunk)) as u32
    }
    fn read(&mut self, index: u16, at: u32, out: &mut [u8]) {
        let first = u64::from(index) * u64::from(self.chunk) + u64::from(at);
        for (i, b) in out.chunks_mut(BLOCK).enumerate() {
            pattern(self.seed, first + i as u64, b);
        }
    }
}

/// A failure of the client library in words: a refusal with the name the specification's error table gives it.
pub fn why(what: &str, e: hsp_client::Error) -> String {
    use hsp_client::code;
    let hsp_client::Error::Refused(c, detail) = e else { return format!("{what}: {e:?}") };
    let name = match c {
        code::TOO_LARGE => "too large: more chunks, or a larger one, than the node takes",
        code::FULL => "the volume is full",
        code::QUOTA => "this namespace is at its limit (the detail, in 4 KiB blocks), counting what snapshots still hold of what it deleted",
        code::BAD_SCHEDULE => "a snapshot schedule the node does not take: a period of 6 hours to 7 days, 2 to 31 kept, each locked for at least the period and 7 days (the detail, in seconds), at most 30 days and no longer than they are kept",
        code::UNAVAILABLE => "unavailable",
        code::BUSY => "busy",
        code::OUT_OF_ORDER => "out of order",
        _ => "see the error table of hsp-v1-spec.md",
    };
    format!("{what}: the node refused, code {c} ({name}){}", detail.map_or(String::new(), |d| format!(", detail {d}")))
}

/// What to store, and how.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    pub namespace: u8,
    pub object: u32,
    /// The generation the object has now (0: it does not exist). The node refuses any other.
    pub base: u64,
    /// The object's size in blocks of 4,096 bytes.
    pub blocks: u64,
    /// Blocks a chunk, 1 to 1,024.
    pub chunk: u32,
    /// Blocks a command, 1 to [`WINDOW_MAX`].
    pub window: u32,
    /// Delete the object after it was read back, so the volume is left as it was found.
    pub delete: bool,
    /// How long to wait for a session, and how long one command may take with its repeats, in milliseconds.
    pub connect_ms: i64,
    pub command_ms: i64,
    pub seed: u64,
}

/// One phase: its commands and how long they took.
#[derive(Clone, Debug, Default)]
pub struct Phase {
    pub ms: i64,
    /// Every command's time from its first datagram to its whole answer, in milliseconds.
    pub commands: Vec<i64>,
}
impl Phase {
    pub fn median(&self) -> i64 {
        let mut c = self.commands.clone();
        c.sort_unstable();
        c.get(c.len() / 2).copied().unwrap_or(0)
    }
    pub fn worst(&self) -> i64 {
        self.commands.iter().copied().max().unwrap_or(0)
    }
    /// The first command (going up, the one that opens the object) and the last (going up, the commit).
    pub fn first(&self) -> i64 {
        self.commands.first().copied().unwrap_or(0)
    }
    pub fn last(&self) -> i64 {
        self.commands.last().copied().unwrap_or(0)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub bytes: u64,
    pub connect_ms: i64,
    pub up: Phase,
    pub down: Phase,
    pub generation: u64,
    pub deleted: bool,
    /// Commands that timed out and were sent again; handshakes the node did not answer.
    pub again: u32,
    pub silent: u32,
    pub sessions: u32,
    /// What the link layer learnt of the path by the end.
    pub round_trip_ms: Option<i64>,
    pub window_parts: u32,
    pub sent: u64,
    pub sent_bytes: u64,
    pub received: u64,
    pub received_bytes: u64,
}

/// The shell around the device's library: the socket, the clock, and the rule for a command that times out.
/// Another host tool (`hsp-sync`) carries its commands with it too.
pub struct Shell<'d, 'k> {
    pub device: &'d mut Device<'k>,
    pub link: &'d mut Udp,
    entropy: &'d mut dyn EntropySource,
    /// The last answer: the message, then its bulk data ([`Shell::command`] gives the two lengths).
    pub answer: Vec<u8>,
    /// Commands that timed out and were sent again; handshakes the node did not answer.
    pub again: u32,
    pub silent: u32,
    command_ms: i64,
}

impl<'d, 'k> Shell<'d, 'k> {
    /// `command_ms`: how long one command may take with its repeats.
    pub fn new(device: &'d mut Device<'k>, link: &'d mut Udp, entropy: &'d mut dyn EntropySource, command_ms: i64) -> Self {
        Shell { device, link, entropy, answer: vec![0u8; STREAM_MAX], again: 0, silent: 0, command_ms }
    }

    /// Everything due now goes out; then one datagram is waited for, at most until the device's next deadline.
    /// The answer's lengths if it came whole. `Err(None)`: the command timed out at the link layer.
    fn turn(&mut self, request: &[u8]) -> Result<Option<(usize, usize)>, Option<String>> {
        let mut out = [0u8; OUT_MAX];
        let mut buf = [0u8; 2048];
        if self.device.revoked() {
            return Err(Some("the node revoked this device: pair it again".into()));
        }
        if self.device.pending() {
            return Err(Some("the owner has not confirmed this device in Mission Control".into()));
        }
        loop {
            match self.device.send(self.link.now(), self.entropy, request, &mut out) {
                Ok(Some(n)) => self.link.send(&out[..n]),
                Ok(None) => break,
                Err(DeviceError::NodeSilent) => {
                    self.silent += 1;
                    break;
                }
                Err(DeviceError::Session(remote::Error::Link(hsp_link::Error::Timeout))) => return Err(None),
                Err(DeviceError::Revoked) => return Err(Some("the node revoked this device: pair it again".into())),
                Err(e) => return Err(Some(format!("the device's library: {e:?}"))),
            }
        }
        let now = self.link.now();
        let wait = (self.device.deadline(now) - now).clamp(1, 250);
        let Some(n) = self.link.recv(&mut buf, wait) else { return Ok(None) };
        let mut whole = None;
        if let Ok(r) = self.device.receive(self.link.now(), &mut buf[..n], &mut self.answer, &mut out) {
            match r.event {
                Event::Answer { message, total } => whole = Some((message, total)),
                Event::Control(c) => {
                    if let Ok(Message::Close(reason)) = Message::decode(c) {
                        if reason == htp_wire::control::reason::REVOKED {
                            return Err(Some("the node revoked this device: pair it again".into()));
                        }
                    }
                }
                _ => {}
            }
            if r.reply_len > 0 {
                self.link.send(&out[..r.reply_len]);
            }
        }
        Ok(whole)
    }

    /// Wait for a session.
    pub fn connect(&mut self, within_ms: i64) -> Result<i64, String> {
        let began = self.link.now();
        // A session that is open took no time to open: the clock is not read a second time, so a millisecond
        // that turns between two readings is not reported as a wait.
        if self.device.connected(began) {
            return Ok(0);
        }
        while !self.device.connected(self.link.now()) {
            if self.link.now() - began > within_ms {
                return Err(format!("no session in {} s: an unknown or removed key, or the node is not reachable", within_ms / 1000));
            }
            self.turn(&[]).map_err(|e| e.unwrap_or_else(|| "a timeout with no command".into()))?;
        }
        Ok(self.link.now() - began)
    }

    /// One command to its answer: the message's length and the whole length in `self.answer`, and the time it
    /// took. A command that times out is sent again, the same bytes: the node answers a request it has seen,
    /// it does not run it twice.
    pub fn command(&mut self, msg: &[u8], bulk: &[u8]) -> Result<(usize, usize, i64), String> {
        let r = self.command_once(msg, bulk);
        if r.is_err() {
            // Given up: the next command must not find this one still under way.
            self.device.abandon();
        }
        r
    }

    fn command_once(&mut self, msg: &[u8], bulk: &[u8]) -> Result<(usize, usize, i64), String> {
        let request = [msg, bulk].concat();
        let began = self.link.now();
        loop {
            while !self.device.connected(self.link.now()) || self.device.busy() {
                if self.link.now() - began > self.command_ms {
                    return Err(format!("a command had no session for {} s", self.command_ms / 1000));
                }
                self.turn(&[]).map_err(|e| e.unwrap_or_else(|| "a timeout with no command".into()))?;
            }
            self.device.begin(msg.len(), request.len()).map_err(|e| format!("the command cannot begin: {e:?}"))?;
            loop {
                if self.link.now() - began > self.command_ms {
                    return Err(format!("no answer to a command in {} s ({} sendings)", self.command_ms / 1000, self.again + 1));
                }
                match self.turn(&request) {
                    Ok(Some((message, total))) => return Ok((message, total, self.link.now() - began)),
                    Ok(None) => {}
                    Err(None) => {
                        self.again += 1;
                        break;
                    }
                    Err(Some(e)) => return Err(e),
                }
            }
        }
    }
}

/// Store the plan's object, read it back and compare every byte, and delete it if the plan says so.
///
/// It may be called again on the same device and link: the session stays, so the second call's
/// `connect_ms` is 0, and the datagrams and bytes of a report are that call's own.
pub fn run(device: &mut Device<'_>, link: &mut Udp, entropy: &mut dyn EntropySource, plan: &Plan) -> Result<Report, String> {
    if plan.blocks == 0 || plan.chunk == 0 || plan.chunk > MAX_CHUNK_BLOCKS || plan.window == 0 || plan.window > WINDOW_MAX {
        return Err(format!("the plan cannot be: a chunk is 1 to {MAX_CHUNK_BLOCKS} blocks, a command 1 to {WINDOW_MAX}, and the object is not empty"));
    }
    let mut source = Pattern { seed: plan.seed, blocks: plan.blocks, chunk: plan.chunk };
    if source.chunks() > usize::from(u16::MAX) {
        return Err("more chunks than an object has (65,535): take larger chunks".into());
    }
    let bulk_max = plan.window as usize * BLOCK;
    let before = (link.sent, link.sent_bytes, link.received, link.received_bytes);
    let mut shell = Shell::new(device, link, entropy, plan.command_ms);
    let mut report = Report { bytes: plan.blocks * BLOCK as u64, connect_ms: shell.connect(plan.connect_ms)?, ..Report::default() };
    let (mut msg, mut bulk) = (vec![0u8; MSG_MAX], vec![0u8; bulk_max]);

    // Up.
    let mut hashes = vec![[0u8; 32]; source.chunks()];
    let mut upload = Upload::new(Client::new(plan.namespace), plan.object, plan.base, plan.window, b"hsp-measure", &mut hashes);
    let began = shell.link.now();
    loop {
        let s = upload.next(&mut source, &mut msg, &mut bulk).map_err(|e| why("the upload", e))?;
        let (message, _, took) = shell.command(&msg[..s.msg], &bulk[..s.bulk])?;
        report.up.commands.push(took);
        if let Sent::Done { generation } = upload.answer(&shell.answer[..message]).map_err(|e| why("the upload", e))? {
            report.generation = generation;
            break;
        }
    }
    report.up.ms = shell.link.now() - began;
    let mut client = upload.client();

    // Down, every block against the pattern.
    let mut download = Download::new(client, plan.object, plan.window).at_least(report.generation);
    let mut expect = vec![0u8; bulk_max];
    let (began, mut read) = (shell.link.now(), 0u64);
    while let Some(s) = download.next(&mut msg).map_err(|e| why("the download", e))? {
        let (message, total, took) = shell.command(&msg[..s.msg], &[])?;
        report.down.commands.push(took);
        let (answer, data) = shell.answer[..total].split_at(message);
        if let Got::Part { index, at, .. } = download.answer(answer, data).map_err(|e| why("the download", e))? {
            if data.is_empty() || data.len() % BLOCK != 0 || data.len() > bulk_max {
                return Err(format!("chunk {index} came back in a part of {} bytes", data.len()));
            }
            source.read(index, at, &mut expect[..data.len()]);
            if data != &expect[..data.len()] {
                return Err(format!("chunk {index} from block {at} came back with other bytes"));
            }
            read += (data.len() / BLOCK) as u64;
        }
    }
    report.down.ms = shell.link.now() - began;
    if read != plan.blocks {
        return Err(format!("{read} blocks came back of {}", plan.blocks));
    }
    client = download.client();

    if plan.delete {
        let (n, request) = client.delete_object(&mut msg, plan.object, report.generation).map_err(|e| why("the delete", e))?;
        let (message, _, _) = shell.command(&msg[..n], &[])?;
        hsp_client::deleted(&shell.answer[..message], request).map_err(|e| why("the delete", e))?;
        report.deleted = true;
    }

    (report.again, report.silent, report.sessions) = (shell.again, shell.silent, shell.device.sessions());
    if let Some(s) = shell.device.session() {
        (report.round_trip_ms, report.window_parts) = (s.path().round_trip_ms(), s.path().window());
    }
    (report.sent, report.sent_bytes) = (shell.link.sent - before.0, shell.link.sent_bytes - before.1);
    (report.received, report.received_bytes) = (shell.link.received - before.2, shell.link.received_bytes - before.3);
    Ok(report)
}
