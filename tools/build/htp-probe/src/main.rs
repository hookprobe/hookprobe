// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! htp-probe: a user device (the phone) against a heqk device's HTP v2 node, from a build host.
//!
//! ```text
//! htp-probe pair --node IP:7654 --invite HEX --name NAME --key-file F [--wait SECONDS]
//! htp-probe ping --node IP:7654 --key-file F [--wait SECONDS] [--command] [--stay]
//! ```
//!
//! `pair` takes the invite of `POST /api/htp/pair` (the QR code's bytes, as hex): it asks the node for its keys,
//! takes them only if they hash to the invite's value, opens the first session with the one-time code and the
//! name, and waits for what the node says (`WAIT`: the owner has not confirmed yet). `ping` opens a session with
//! the key and the node's keys the key file holds; with `--command` it also sends one small storage command, and
//! with `--stay` it keeps the session for the whole `--wait` (to see the `CLOSE` when the owner removes or declines
//! the device meanwhile).
//!
//! One line a state, on standard output:
//!
//! ```text
//! KEY new|loaded <device id> <file>
//! KEYS ok|wrong|none ...          the key answer against the invite's hash
//! SESSION open|failed ...
//! WAIT owner                      pending: the owner confirms the device in Mission Control
//! CLOSE reason <n> (<meaning>)    1 = revoked: the device stops for good
//! OPEN                            a session is open and the node said neither WAIT nor CLOSE
//! ANSWER <bytes>|none             with --command
//! RESULT <state>                  the last line; the exit code is 0 for pending / open, 1 otherwise
//! ```
//!
//! The key file (mode 600) holds the device's Ed25519 seed, made here from the operating system's random numbers,
//! and after pairing the node's public keys. All of the protocol is the device's own library (hsp-link, htp-wire,
//! htp-noise), unchanged.
use hsp_link::device::{Device, OUT_MAX};
use hsp_link::pairing::{Pairing, KEY_DATAGRAM};
use hsp_link::remote::Event;
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{KeyPair, ResponderPub};
use htp_wire::control::Message;
use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

/// The operating system's random numbers; a failure fails the call (no stand-in).
struct OsEntropy;
impl EntropySource for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::getrandom(out).map_err(|_| EntropyError::Unavailable)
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

/// The storage service's number for a device, as Mission Control lists it: the first 8 bytes (LE) of
/// SHA-256("HTP2-device-v1" ‖ key), 16 hex digits.
fn device_id(pk: &[u8; 32]) -> String {
    let mut b = Vec::with_capacity(46);
    b.extend_from_slice(b"HTP2-device-v1");
    b.extend_from_slice(pk);
    let h = boot_abi::sha256::digest(&b);
    format!("{:016x}", u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]))
}

struct KeyFile {
    seed: [u8; 32],
    node: Option<([u8; 32], Vec<u8>)>,
}

impl KeyFile {
    fn read(path: &str) -> Result<Option<KeyFile>, String> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{path}: {e}")),
        };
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
        let seed: [u8; 32] = seed.and_then(|s| s.try_into().ok()).ok_or_else(|| format!("{path}: no 32-byte seed"))?;
        let node = match (x.and_then(|x| <[u8; 32]>::try_from(x).ok()), ek) {
            (Some(x), Some(ek)) => Some((x, ek)),
            _ => None,
        };
        Ok(Some(KeyFile { seed, node }))
    }

    /// Written whole to a new file of mode 600, then moved over the old one.
    fn write(&self, path: &str) -> Result<(), String> {
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = format!("{path}.new");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).map_err(|e| format!("{tmp}: {e}"))?;
        let mut text = format!("seed={}\n", hex(&self.seed));
        if let Some((x, ek)) = &self.node {
            text += &format!("node_x25519={}\nnode_mlkem768={}\n", hex(x), hex(ek));
        }
        f.write_all(text.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| format!("{tmp}: {e}"))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("{path}: {e}"))
    }

    fn keypair(&self) -> KeyPair {
        KeyPair::from_seed(ed25519_compact::Seed::new(self.seed))
    }
}

struct Args {
    node: SocketAddr,
    key_file: String,
    invite: Option<String>,
    name: String,
    wait_s: u64,
    command: bool,
    stay: bool,
}

fn args(rest: &[String]) -> Result<Args, String> {
    let (mut node, mut key_file, mut invite, mut name, mut wait_s, mut command, mut stay) = (None, None, None, String::from("htp-probe"), 20u64, false, false);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--node" => node = Some(val()?.parse::<SocketAddr>().map_err(|e| format!("--node: {e}"))?),
            "--key-file" => key_file = Some(val()?),
            "--invite" => invite = Some(val()?),
            "--name" => name = val()?,
            "--wait" => wait_s = val()?.parse().map_err(|e| format!("--wait: {e}"))?,
            "--command" => command = true,
            "--stay" => stay = true,
            _ => return Err(format!("unknown argument {a}")),
        }
    }
    Ok(Args { node: node.ok_or("--node IP:PORT is needed")?, key_file: key_file.ok_or("--key-file F is needed")?, invite, name, wait_s, command, stay })
}

struct Link {
    sock: UdpSocket,
    node: SocketAddr,
    t0: Instant,
}

impl Link {
    fn open(node: SocketAddr) -> Result<Link, String> {
        let bind = if node.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = UdpSocket::bind(bind).map_err(|e| format!("socket: {e}"))?;
        Ok(Link { sock, node, t0: Instant::now() })
    }
    /// The device's clock: milliseconds, starting well above zero.
    fn now(&self) -> i64 {
        1_000_000 + self.t0.elapsed().as_millis() as i64
    }
    fn send(&self, d: &[u8]) -> bool {
        self.sock.send_to(d, self.node).is_ok()
    }
    /// One datagram from the node, waiting at most `ms`.
    fn recv(&self, buf: &mut [u8], ms: i64) -> Option<usize> {
        let _ = self.sock.set_read_timeout(Some(Duration::from_millis(ms.clamp(1, 60_000) as u64)));
        match self.sock.recv_from(buf) {
            Ok((n, from)) if from == self.node => Some(n),
            _ => None,
        }
    }
}

fn close_meaning(r: u64) -> &'static str {
    match r {
        0 => "normal",
        1 => "revoked",
        2 => "shutdown",
        3 => "handshake again",
        _ => "unknown",
    }
}

/// What the node said in a control message. Some(state) when it settles the run.
fn control(msg: &[u8]) -> Option<&'static str> {
    match Message::decode(msg) {
        Ok(Message::Wait(w)) => {
            println!("WAIT {}", if w == htp_wire::control::wait::OWNER { "owner" } else { "other" });
            Some("pending")
        }
        Ok(Message::Close(r)) => {
            println!("CLOSE reason {} ({})", r, close_meaning(r));
            Some(if r == htp_wire::control::reason::REVOKED { "revoked" } else { "closed" })
        }
        Ok(_) => {
            println!("CONTROL other ({} bytes)", msg.len());
            None
        }
        Err(_) => {
            println!("CONTROL undecoded ({} bytes)", msg.len());
            None
        }
    }
}

fn pair(a: &Args) -> Result<&'static str, String> {
    let invite = unhex(a.invite.as_deref().ok_or("--invite HEX is needed")?).ok_or("--invite is not hex")?;
    let pairing = Pairing::scan(&invite).map_err(|e| format!("the invite does not decode: {e:?}"))?;
    for e in pairing.endpoints() {
        println!("INVITE endpoint {} port {}", e.addr[..e.len as usize].iter().map(|b| b.to_string()).collect::<Vec<_>>().join("."), e.port);
    }
    let mut ent = OsEntropy;
    ent.health_check().map_err(|_| "the operating system's random numbers failed")?;
    let mut kf = match KeyFile::read(&a.key_file)? {
        Some(k) => {
            println!("KEY loaded {} {}", device_id(&k.keypair().pk), a.key_file);
            k
        }
        None => {
            let k = KeyFile { seed: ent.fill_32().map_err(|_| "no random numbers")?, node: None };
            k.write(&a.key_file)?;
            println!("KEY new {} {}", device_id(&k.keypair().pk), a.key_file);
            k
        }
    };
    let kp = kf.keypair();
    let link = Link::open(a.node)?;

    // the key request: as long as the answer; sent again while nothing comes
    let mut req = [0u8; KEY_DATAGRAM];
    let n = pairing.request(&mut req).ok_or("no key request")?;
    let mut buf = [0u8; 2048];
    let mut keys = None;
    'ask: for _ in 0..5 {
        link.send(&req[..n]);
        let until = link.now() + 1_000;
        while link.now() < until {
            let Some(m) = link.recv(&mut buf, until - link.now()) else { continue };
            match pairing.keys(&buf[..m]) {
                Ok(k) => {
                    println!("KEYS ok (request {} bytes, answer {} bytes, the hash matches the invite)", n, m);
                    keys = Some(k);
                    break 'ask;
                }
                Err(hsp_link::pairing::Error::WrongKeys) => {
                    println!("KEYS wrong (the answer does not hash to the invite's value)");
                    return Ok("wrong-keys");
                }
                Err(_) => {}
            }
        }
    }
    let Some(keys) = keys else {
        println!("KEYS none (no answer to 5 key requests: no open window, or the node is not reachable)");
        return Ok("no-keys");
    };
    kf.node = Some((keys.node().x_pk(), keys.node().k_ek_bytes().to_vec()));
    kf.write(&a.key_file)?;

    // the first handshake: the code, the key and the name inside msg1
    let mut index = [0u8; 4];
    ent.fill(&mut index).map_err(|_| "no random numbers")?;
    let mut hello = pairing.hello(&kp, &keys, &mut ent, u32::from_le_bytes(index) | 1, &a.name).map_err(|e| format!("the handshake cannot begin: {e:?}"))?;
    let mut payload = [0u8; 512];
    let mut channel = None;
    'hs: for k in 0..5u32 {
        let emit = |d: &[u8]| link.send(d);
        if k == 0 {
            hello.datagrams(emit);
        } else {
            hello.resend(link.now(), emit);
        }
        let until = link.now() + (1_000i64 << k);
        while link.now() < until {
            let Some(m) = link.recv(&mut buf, until - link.now()) else { continue };
            match hello.receive(link.now(), &buf[..m], &mut payload) {
                Ok(Some((c, _))) => {
                    channel = Some(c);
                    break 'hs;
                }
                Ok(None) => {}
                Err(hsp_link::connect::Error::NotOurs) => {}
                Err(e) => {
                    println!("SESSION failed ({e:?})");
                    return Ok("failed");
                }
            }
        }
    }
    let Some(channel) = channel else {
        println!("SESSION failed (no answer to the handshake: a wrong or spent code, or the window closed)");
        return Ok("failed");
    };
    let (ours, theirs) = channel.indices();
    println!("SESSION open (indices {ours:#010x} / {theirs:#010x})");

    // what the node says in the session: WAIT while the owner has not confirmed, CLOSE 1 if declined
    let mut remote = channel.storage();
    let mut ans = vec![0u8; hsp_link::STREAM_MAX];
    let mut out = [0u8; OUT_MAX];
    let end = link.now() + a.wait_s as i64 * 1_000;
    let mut state = "open";
    while link.now() < end {
        while let Ok(Some(n)) = remote.send(link.now(), &[], &mut out) {
            link.send(&out[..n]);
        }
        let Some(m) = link.recv(&mut buf, (end - link.now()).min(500)) else { continue };
        if let Ok(r) = remote.receive(link.now(), &mut buf[..m], &mut ans, &mut out) {
            let settled = if let Event::Control(c) = r.event { control(c) } else { None };
            if r.reply_len > 0 {
                link.send(&out[..r.reply_len]);
            }
            if let Some(s) = settled {
                state = s;
                break;
            }
        }
    }
    if state == "open" {
        println!("OPEN (the node said neither WAIT nor CLOSE in {} s)", a.wait_s);
    }
    Ok(state)
}

/// The self-test's small storage command (kernel htplive.rs, `[P-htp-live]`): answered once the owner confirmed
/// the device, where the node serves storage.
fn small_command(req: &mut [u8]) -> usize {
    let mut w = hsp_wire::Writer::new(req);
    w.map(5);
    for (k, v) in [(0u64, 1u64), (1, 0x30), (2, 1), (3, 1)] {
        w.uint(k);
        w.uint(v);
    }
    w.uint(5);
    w.map(2);
    w.uint(0);
    w.uint(99);
    w.uint(1);
    w.uint(0);
    w.finish().map_or(0, |b| b.len())
}

fn ping(a: &Args) -> Result<&'static str, String> {
    let kf = KeyFile::read(&a.key_file)?.ok_or_else(|| format!("{}: no key file (pair first)", a.key_file))?;
    let (x, ek) = kf.node.clone().ok_or_else(|| format!("{}: no node keys (pair first)", a.key_file))?;
    let node = ResponderPub::from_provisioned(x, &ek).ok_or("the key file's node keys do not decode")?;
    let kp = kf.keypair();
    println!("KEY loaded {} {}", device_id(&kp.pk), a.key_file);
    let mut ent = OsEntropy;
    ent.health_check().map_err(|_| "the operating system's random numbers failed")?;
    let link = Link::open(a.node)?;
    let mut dev = Device::new(&kp, &node);
    let mut req = vec![0u8; hsp_link::STREAM_MAX];
    let mut ans = vec![0u8; hsp_link::STREAM_MAX];
    let mut out = [0u8; OUT_MAX];
    let mut buf = [0u8; 2048];
    let end = link.now() + a.wait_s as i64 * 1_000;
    let (mut opened_at, mut rlen, mut asked, mut answered) = (None, 0usize, false, false);
    let mut state = "no-session";
    while link.now() < end {
        let now = link.now();
        if dev.revoked() {
            state = "revoked";
            break;
        }
        if dev.connected(now) && opened_at.is_none() {
            opened_at = Some(now);
            state = "open";
            println!("SESSION open ({} so far)", dev.sessions());
        }
        if dev.pending() {
            state = "pending";
            if !a.stay {
                break;
            }
        }
        if let Some(t) = opened_at {
            if a.command && !asked && !dev.busy() && dev.connected(now) && !dev.pending() {
                rlen = small_command(&mut req);
                asked = dev.begin(rlen, rlen).is_ok();
            }
            // an open session the node says nothing in: confirmed. Three seconds for a WAIT to arrive.
            if !a.stay && ((!a.command && now - t >= 3_000) || answered) {
                break;
            }
        }
        for _ in 0..64 {
            match dev.send(now, &mut ent, &req[..rlen], &mut out) {
                Ok(Some(n)) => {
                    link.send(&out[..n]);
                }
                _ => break,
            }
        }
        let wait = (dev.deadline(link.now()) - link.now()).clamp(1, 250).min(end - link.now());
        let Some(m) = link.recv(&mut buf, wait) else { continue };
        if let Ok(r) = dev.receive(link.now(), &mut buf[..m], &mut ans, &mut out) {
            let mut settled = None;
            match r.event {
                Event::Control(c) => settled = control(c),
                Event::Answer { message, .. } => {
                    println!("ANSWER {} bytes", message);
                    answered = true;
                }
                _ => {}
            }
            if r.reply_len > 0 {
                link.send(&out[..r.reply_len]);
            }
            if let Some(s) = settled {
                state = s;
                if s != "pending" {
                    break;
                }
            }
        }
    }
    if dev.revoked() {
        state = "revoked";
    }
    match state {
        "open" => {
            if a.command && !answered {
                println!("ANSWER none (no answer in {} s: the node does not serve storage, or the command was lost)", a.wait_s);
            }
            println!("OPEN (the node said neither WAIT nor CLOSE)");
        }
        "no-session" => println!("SESSION failed (no answer to the handshake in {} s: an unknown or removed key, or the node is not reachable)", a.wait_s),
        _ => {}
    }
    Ok(state)
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let usage = "usage: htp-probe pair --node IP:7654 --invite HEX --name NAME --key-file F [--wait S]\n       htp-probe ping --node IP:7654 --key-file F [--wait S] [--command] [--stay]";
    let r = match argv.get(1).map(String::as_str) {
        Some("pair") => args(&argv[2..]).and_then(|a| pair(&a)),
        Some("ping") => args(&argv[2..]).and_then(|a| ping(&a)),
        _ => Err(usage.to_string()),
    };
    match r {
        Ok(state) => {
            println!("RESULT {state}");
            std::process::exit(if matches!(state, "pending" | "open") { 0 } else { 1 });
        }
        Err(e) => {
            eprintln!("htp-probe: {e}");
            std::process::exit(2);
        }
    }
}
