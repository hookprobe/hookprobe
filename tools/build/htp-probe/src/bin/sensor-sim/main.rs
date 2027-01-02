// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! sensor-sim: a simulated sensor unit for the kernel bench `sensorsvc` (backlog I-1 / I-2), from a build host.
//!
//! ```text
//! sensor-sim --node IP:PORT --boot N [--first] [--file F] ordinary SECONDS | hostile | quota | keep | again | flood SECONDS PER_SECOND
//! ```
//!
//! The unit's side is `os/rf/sensor-unit` and the channel is `htp-noise`, both unchanged; the keys are the TEST keys of
//! `hal::sensorsvc`. Every observation is made up, and nothing here came from a radio. The last line says what the service
//! has to have counted for it: `EXPECT accepted=12 replayed=3`. `quota` prints `SENT n` instead, `flood` too.
//!
//! `--first` says that the service never heard this unit before; without it a higher `--boot` has to be counted as a restart.
//!
//! - `ordinary`: a unit as it is meant to be: boot report, heartbeats, health, band aggregates and bursts.
//! - `hostile`: authentic records, and then replayed, malformed, oversized, misattributed and forged ones, each counted.
//! - `quota`: many more good records than the rate allows, at once.
//! - `keep`: an ordinary exchange whose datagrams are written to `--file`; `again` sends that file, byte for byte.
//! - `flood`: forged datagrams from somebody without a key, as fast as asked.
use hal::sensorsvc::{NAMES, TEST_SETUP, TEST_UNIT_SEED};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{htp_hs, htp_rec, HsReasm, InitiatorRandomness, KeyPair, ResponderPub, ResponderStatic, Session};
use sensor_ingest::*;
use sensor_unit::{Config, Firmware, Poll, Unit};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

/// The operating system's random numbers; a failure fails the call (no stand-in).
struct OsEntropy;
impl EntropySource for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::getrandom(out).map_err(|_| EntropyError::Unavailable)
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

/// What lies between the unit and the node: a socket, or the service itself in the tests.
pub trait Link {
    fn send(&mut self, d: &[u8]);
    /// An answer, if one comes soon.
    fn answer(&mut self) -> Option<Vec<u8>>;
    fn wait(&mut self, ms: u64);
    fn now_us(&self) -> u64;
}

struct Udp {
    socket: UdpSocket,
    began: Instant,
    kept: Option<Vec<Vec<u8>>>,
}

impl Link for Udp {
    fn send(&mut self, d: &[u8]) {
        if let Some(kept) = &mut self.kept {
            kept.push(d.to_vec());
        }
        let _ = self.socket.send(d);
    }
    fn answer(&mut self) -> Option<Vec<u8>> {
        let mut b = [0u8; 2048];
        self.socket.recv(&mut b).ok().map(|n| b[..n].to_vec())
    }
    fn wait(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
    fn now_us(&self) -> u64 {
        self.began.elapsed().as_micros() as u64
    }
}

/// An open channel to the node.
pub struct Channel {
    session: Session,
    node_index: u32,
}

/// What the service has to have counted, by the names of `hal::sensorsvc::NAMES`.
#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Expect(pub [u32; NAMES.len()]);

impl Expect {
    fn add(&mut self, name: &str, n: u32) {
        self.0[NAMES.iter().position(|x| *x == name).expect("a count of that name")] += n;
    }
    fn line(&self) -> String {
        NAMES.iter().zip(self.0).filter(|(_, n)| *n > 0).map(|(k, n)| format!(" {k}={n}")).collect()
    }
}

/// A handshake as the holder of `seed`. `None` = no answer that proves the node.
pub fn open(link: &mut impl Link, seed: [u8; 32]) -> Option<Channel> {
    let me = KeyPair::from_seed(ed25519_compact::Seed::new(seed));
    let node = node_public();
    let random = InitiatorRandomness::from_entropy(&mut OsEntropy).ok()?;
    let (msg, pending) = htp_noise::initiator_write_msg1(&me, &node, &random, &[])?;
    let mut i = [0u8; 4];
    OsEntropy.fill(&mut i).ok()?;
    let index = u32::from_le_bytes(i);
    htp_hs::chunk(htp_hs::INIT, index, None, msg.as_slice(), |d| {
        link.send(d);
        true
    });
    let mut parts = HsReasm::new();
    while let Some(d) = link.answer() {
        let Some((htp_hs::RESPONSE, to, Some(node_index), part)) = htp_hs::parse(&d) else { continue };
        if to == index && parts.feed(part) == Ok(Some(parts.message().len())) {
            return htp_noise::initiator_read_msg2(pending, parts.message()).ok().map(|(session, _)| Channel { session, node_index });
        }
    }
    None
}

/// The node's public keys, which a unit is given when it is enrolled.
fn node_public() -> ResponderPub {
    let [x, d, z] = &TEST_SETUP.node;
    ResponderStatic::from_seeds(x, d, z).public()
}

impl Channel {
    fn seal(&mut self, stream: u8, record: &[u8]) -> Vec<u8> {
        let mut d = [0u8; 2048];
        let n = htp_rec::seal(&mut self.session.send, self.node_index, stream, record, &mut d).expect("a record fits a datagram");
        d[..n].to_vec()
    }
    fn send(&mut self, link: &mut impl Link, record: &[u8]) -> Vec<u8> {
        let d = self.seal(hal::sensorsvc::STREAM, record);
        link.send(&d);
        d
    }
}

pub fn unit(boot: u32) -> Unit<64> {
    let cfg = Config { key_ref: TEST_SETUP.key_ref, max_record: 320, rate_per_s: 40, burst: 10, heartbeat_period_us: 1_000_000, health_period_us: 10_000_000, bursts_per_record: 4 };
    let firmware = Firmware { version: 1, version_counter: 1, measurement: TEST_SETUP.measurement };
    let mut u = Unit::new(cfg, firmware, boot, Reason::PowerOn, 0).expect("the unit's configuration");
    u.set_health(Health { conditions: OpSet::EMPTY, temperature_dc: 400, band_plan: 1, gain_mode: 1 });
    u.link_up();
    u
}

fn time(mono_us: u64) -> UnitTime {
    UnitTime { mono_us, wall_us: Some(1_800_000_000_000_000 + mono_us), uncertainty_us: Some(4_000), source: TimeSource::Sntp }
}

fn seen(detail: Detail<'_>) -> Observation<'_> {
    Observation { gain: 1, uncertainty_cdb: 200, centre_khz: 868_300, width_khz: 600, window_us: 1_000_000, value_cdb: -10_400, unit: sensor_ingest::Unit::CentiDbfs, detail }
}
const AGGREGATE: Detail<'static> = Detail::Aggregate { peak_cdb: -7_000, occupancy_pm: 12 };

/// The unit as it is meant to be, for `seconds`: how many records it sent.
pub fn ordinary(link: &mut impl Link, ch: &mut Channel, boot: u32, seconds: u64) -> Expect {
    let (mut u, mut e, mut out) = (unit(boot), Expect::default(), [0u8; MAX_RECORD]);
    let from = link.now_us();
    while link.now_us() - from < seconds * 1_000_000 {
        let now = time(link.now_us() - from);
        u.observe(now, &seen(AGGREGATE));
        u.observe(now, &seen(Detail::Burst { offset_us: 1_000, duration_us: 4_000 }));
        while let Poll::Record { len, .. } = u.poll(now, &mut out) {
            ch.send(link, &out[..len]);
            e.add("accepted", 1);
        }
        link.wait(100);
    }
    e
}

/// One record with these numbers.
pub fn record(key_ref: u32, boot: u32, seq: u64, body: Body<'_>) -> Vec<u8> {
    let mut b = [0u8; MAX_RECORD];
    let n = encode(&Record { header: Header { minor: MINOR, key_ref, boot, seq, time: time(seq * 1_000) }, body }, &mut b).expect("the record fits");
    b[..n].to_vec()
}
pub fn good(boot: u32, seq: u64) -> Vec<u8> {
    record(TEST_SETUP.key_ref, boot, seq, Body::Observation(seen(AGGREGATE)))
}

/// Ten good records, and one of every kind that has to be refused, each within the rate. `ch` was opened for boot `boot`,
/// which has to be at least 1.
pub fn hostile(link: &mut impl Link, ch: &mut Channel, boot: u32) -> Expect {
    let mut e = Expect::default();
    // below the 50 a second of the service
    let pace = 30;
    let mut kept = Vec::new();
    for seq in 0..10 {
        kept.push(ch.send(link, &good(boot, seq)));
        link.wait(pace);
    }
    e.add("accepted", 10);

    // the same datagrams again: the channel's window
    for d in &kept[6..] {
        link.send(d);
        link.wait(pace);
    }
    e.add("datagram_replayed", 4);
    // records numbered as before, in new datagrams: the table. The last is of an earlier boot.
    for (b, seq) in [(boot, 9), (boot, 3), (boot, 0), (boot - 1, 700)] {
        ch.send(link, &good(b, seq));
        link.wait(pace);
    }
    e.add("replayed", 4);

    // authentic, and not a record: cut short at every kind of place, a type and a version nobody knows, bytes after the end,
    // nothing at all, and a stream that is not the unit's
    let whole = good(boot, 20);
    let (mut kind, mut version, mut longer) = (whole.clone(), whole.clone(), whole.clone());
    // which byte is the version and which the type is the layout's business: each is found by what its reader says of it
    let at = |why: fn(&Refusal) -> bool| (0..HEADER_LEN).find(|i| {
        let mut b = whole.clone();
        b[*i] = 0xEE;
        matches!(decode(&b), Err(r) if why(&r))
    });
    version[at(|r| matches!(r, Refusal::UnknownVersion { .. })).expect("the version byte")] = 0xEE;
    kind[at(|r| matches!(r, Refusal::UnknownType { .. })).expect("the type byte")] = 0xEE;
    longer.push(0);
    let bad = [&whole[..0], &whole[..1], &whole[..HEADER_LEN - 1], &whole[..HEADER_LEN], &whole[..whole.len() - 1], &kind, &version, &longer];
    for b in bad {
        ch.send(link, b);
        link.wait(pace);
    }
    let other = ch.seal(htp_rec::STORAGE, &good(boot, 21));
    link.send(&other);
    link.wait(pace);
    e.add("malformed", bad.len() as u32 + 1);

    // longer than the limit, and naming another sensor
    ch.send(link, &vec![1u8; 321]);
    link.wait(pace);
    e.add("over_size", 1);
    ch.send(link, &record(TEST_SETUP.key_ref + 1, boot, 22, Body::Observation(seen(AGGREGATE))));
    link.wait(pace);
    e.add("wrong_sensor", 1);

    // somebody without the key: one bit changed in the sequence, the text and the tag; then other channels and plain noise
    let d = ch.seal(hal::sensorsvc::STREAM, &good(boot, 23));
    for i in [htp_rec::HEADER, htp_rec::HEADER + 20, d.len() - 1] {
        let mut forged = d.clone();
        forged[i] ^= 1;
        link.send(&forged);
        link.wait(pace);
    }
    e.add("not_authentic", 3);
    let mut elsewhere = d.clone();
    elsewhere[4] ^= 1;
    for b in [&elsewhere[..], &d[..7], &[0u8; 40][..], b"GET / HTTP/1.1\r\n\r\n"] {
        link.send(b);
        link.wait(pace);
    }
    e.add("not_ours", 4);
    // the genuine datagram they were made from still counts once
    link.send(&d);
    link.wait(pace);
    e.add("accepted", 1);
    e.add("missing", 13); // numbers 10 to 22: none of them came in a record that was taken

    // a broadcast message names its sender: taken, counted, not read
    ch.send(link, &record(TEST_SETUP.key_ref, boot, 24, Body::Observation(seen(Detail::Message { protocol: PROTOCOL_REMOTE_ID, bytes: &[0x12; 25] }))));
    link.wait(pace);
    e.add("accepted", 1);
    e.add("identifying", 1);

    // a handshake with a key nobody enrolled gets no answer, and the channel in use stays
    assert!(open(link, [0x77; 32]).is_none(), "the node answered a key that is not enrolled");
    e.add("handshake_refused", 1);
    ch.send(link, &good(boot, 25));
    link.wait(pace);
    e.add("accepted", 1);
    e
}

/// Good records, far too many: `n` of them, one every `every_ms`. The next one has the number `n`.
pub fn quota(link: &mut impl Link, ch: &mut Channel, boot: u32, n: u64, every_ms: u64) {
    for seq in 0..n {
        ch.send(link, &good(boot, seq));
        link.wait(every_ms);
    }
}

/// Forged datagrams, in turn: a record for an index nobody has, noise, a piece of a handshake.
pub fn forged(i: u64) -> Vec<u8> {
    let mut d = vec![0u8; 120];
    OsEntropy.fill(&mut d).expect("random numbers");
    match i % 3 {
        0 => d[..4].copy_from_slice(&[htp_rec::TRANSPORT, 0, 0, 0]),
        1 => {}
        _ => {
            d.resize(htp_hs::HEADER + htp_noise::HS_DGRAM_MAX, 0x5A);
            d[..4].copy_from_slice(&[htp_hs::INIT, 0, 0, 0]);
            d[8..12].copy_from_slice(&[0xB0, 0x09, 0, 0]); // 2,480 bytes in all, from the start
        }
    }
    d
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut node, mut boot, mut first, mut file, mut what) = (None, 1u32, false, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--node" => node = it.next(),
            "--boot" => boot = it.next().and_then(|v| v.parse().ok()).expect("--boot N"),
            "--first" => first = true,
            "--file" => file = it.next(),
            _ => what.push(a.as_str()),
        }
    }
    let number = |i: usize| what.get(i).and_then(|v| v.parse::<u64>().ok()).expect("a number");
    let socket = UdpSocket::bind("0.0.0.0:0").expect("a socket");
    socket.connect(node.expect("--node IP:PORT")).expect("the node's address");
    socket.set_read_timeout(Some(Duration::from_secs(2))).expect("a timeout");
    let mut link = Udp { socket, began: Instant::now(), kept: None };
    let channel = |link: &mut Udp| {
        open(link, TEST_UNIT_SEED).unwrap_or_else(|| {
            println!("NO CHANNEL");
            std::process::exit(1)
        })
    };
    match what.first().copied() {
        Some("ordinary") => {
            let mut ch = channel(&mut link);
            let mut e = ordinary(&mut link, &mut ch, boot, number(1));
            e.add("channels", 1);
            e.add("unit_restarts", !first as u32);
            println!("EXPECT{}", e.line());
        }
        Some("hostile") => {
            let mut ch = channel(&mut link);
            let mut e = hostile(&mut link, &mut ch, boot);
            e.add("channels", 1);
            e.add("unit_restarts", !first as u32);
            println!("EXPECT{}", e.line());
        }
        Some("quota") => {
            let mut ch = channel(&mut link);
            quota(&mut link, &mut ch, boot, number(1), number(2));
            println!("SENT {}", number(1));
        }
        Some("keep") => {
            link.kept = Some(Vec::new());
            let mut ch = channel(&mut link);
            for seq in 0..5 {
                ch.send(&mut link, &good(boot, seq));
                link.wait(30);
            }
            let kept = link.kept.take().unwrap_or_default();
            let b: Vec<u8> = kept.iter().flat_map(|d| [&(d.len() as u16).to_le_bytes()[..], d].concat()).collect();
            std::fs::write(file.expect("--file F"), b).expect("the file");
            println!("EXPECT accepted=5 channels=1{}", if first { "" } else { " unit_restarts=1" });
        }
        Some("again") => {
            let b = std::fs::read(file.expect("--file F")).expect("the file");
            let mut rest = &b[..];
            let mut n = 0;
            while let Some((len, more)) = rest.split_first_chunk::<2>() {
                let (d, after) = more.split_at(u16::from_le_bytes(*len) as usize);
                link.send(d);
                link.wait(30);
                (rest, n) = (after, n + 1);
            }
            println!("SENT {n}");
        }
        Some("flood") => {
            let (seconds, rate) = (number(1), number(2));
            let n = seconds * rate;
            for i in 0..n {
                link.send(&forged(i));
                let due = i * 1_000_000 / rate;
                if let Some(ahead) = due.checked_sub(link.now_us()).filter(|a| *a > 500) {
                    std::thread::sleep(Duration::from_micros(ahead));
                }
            }
            println!("SENT {n}");
        }
        _ => panic!("ordinary | hostile | quota | keep | again | flood"),
    }
}
