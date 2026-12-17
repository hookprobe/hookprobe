// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One device's whole way, with nothing replaced by a shortcut: it pairs from the QR code, opens a session,
//! sends a file through the client core, the session reaches its 24 hours in the middle of the upload, the
//! device opens the next session on the keys it kept, takes the upload up again and reads the file back.
//!
//! The device's side is the library code a shell would call (`pairing`, `connect`, `remote`, `hsp-client`).
//! The node is played here from the pieces a node has: `pair::Window`, the responder and the record functions
//! of `htp-noise` (the crate the kernel links), `hsp_link::Server`, and the command core on the storage engine.
use ed25519_compact::{KeyPair, Seed};
use hpsf::sim::Ram;
use hpsf::{Fs, BLOCK};
use hsp_client::{Client, Download, Got, Sent, Source, Upload};
use hsp_core::{Authority, Core, Rights, Volume};
use hsp_link::connect::{Channel, Hello, RENEW_MS, SESSION_MS};
use hsp_link::pairing::{NodeKeys, Pairing, KEY_DATAGRAM};
use hsp_link::remote::{self, Event, Remote, DATAGRAM_MAX};
use hsp_link::{Server, ACK, FRAME_MAX, STREAM_MAX};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::htp_hs::{self, Hs};
use htp_noise::{htp_rec, responder_read_msg1_with, responder_write_msg2, HsReasm, RecordRx, RecordTx, RekeyPolicy, ResponderRandomness, ResponderStatic};
use htp_wire::pair::{self, Endpoint, Enroll, Invite, Suite, Window, CODE_LEN};

const WINDOW: u32 = 16;
const MSG_MAX: usize = 1400;
const BULK: usize = WINDOW as usize * BLOCK;
const CODE: [u8; CODE_LEN] = [0x5a; CODE_LEN];
/// What a storage frame is called inside a record (specification section 6).
const STORAGE: u8 = 3;

struct Counter(u8);
impl EntropySource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for b in out {
            self.0 = self.0.wrapping_mul(13).wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

/// Who a session's commands come from: the node knows it from the handshake, never from a message.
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

/// One session at the node.
struct Sess {
    own: u32,
    device: u32,
    tx: RecordTx,
    rx: RecordRx,
    server: Server,
    request: Vec<u8>,
    answer: Vec<u8>,
    commands: usize,
}

struct Node {
    keys: ResponderStatic,
    window: Window,
    /// The one enrolled device's key.
    enrolled: Option<[u8; 32]>,
    name: String,
    reasm: HsReasm,
    sessions: Vec<Sess>,
    fs: Fs<'static, Ram>,
    core: Core<'static>,
    dropped: usize,
}

fn node() -> Node {
    let mut d = Ram::new(8192);
    Fs::format(&mut d).unwrap();
    let bitmap = Box::leak(vec![0u64; hpsf::Space::words(8192)].into_boxed_slice());
    let block = Box::leak(Box::new([0u8; BLOCK]));
    let mut fs = Fs::mount(d, bitmap, block).unwrap();
    fs.forget_transfers().unwrap();
    let hashes = Box::leak(vec![[0u8; 32]; 64].into_boxed_slice());
    Node {
        keys: ResponderStatic::from_seeds(&[0x20; 32], &[0x21; 32], &[0x22; 32]),
        window: Window::open(CODE, 0),
        enrolled: None,
        name: String::new(),
        reasm: HsReasm::new(),
        sessions: vec![],
        fs,
        core: Core::new([7; 32], hashes),
        dropped: 0,
    }
}

impl Node {
    fn public(&self) -> pair::NodeKeys {
        let public = self.keys.public();
        let mut keys = pair::NodeKeys { x25519: public.x_pk(), mlkem_ek: [0; pair::MLKEM_EK_LEN] };
        keys.mlkem_ek.copy_from_slice(public.k_ek_bytes());
        keys
    }

    fn qr(&self) -> Vec<u8> {
        let mut endpoints = [None; pair::MAX_ADDRS];
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&[192, 168, 1, 1]);
        endpoints[0] = Some(Endpoint { addr, len: 4, port: 51820 });
        let mut out = [0u8; 256];
        let n = Invite { keys_hash: self.public().hash(), code: CODE, endpoints }.encode(&mut out).unwrap();
        out[..n].to_vec()
    }

    /// A datagram arrived on the node's port: what it sends back.
    fn datagram(&mut self, now: i64, d: &[u8]) -> Vec<Vec<u8>> {
        match d.first() {
            Some(5) => {
                let mut out = vec![0u8; KEY_DATAGRAM];
                self.window.answer(now, d, &self.public(), &mut out).map(|_| vec![out]).unwrap_or_default()
            }
            Some(1) => self.hello(now, d),
            Some(4) => self.record(now, d),
            _ => {
                self.dropped += 1;
                vec![]
            }
        }
    }

    fn hello(&mut self, now: i64, d: &[u8]) -> Vec<Vec<u8>> {
        let Some(Hs::Init { index, cookie: None, chunk }) = htp_hs::parse_any(d) else { return vec![] };
        if !matches!(self.reasm.feed(chunk), Ok(Some(_))) {
            return vec![];
        }
        // An enrolled device, or any device while the pairing window is open.
        let (enrolled, open) = (self.enrolled, self.window.is_open(now));
        let read = responder_read_msg1_with(&self.keys, |pk| enrolled.map_or(open, |e| e == *pk), self.reasm.message());
        self.reasm.reset();
        let Ok(pending) = read else {
            self.dropped += 1;
            return vec![];
        };
        if self.enrolled.is_none() {
            // Enrolled only if the payload names the key the handshake proved, and the code redeems.
            let proved = *pending.initiator_identity();
            let Ok(enroll) = Enroll::decode(pending.payload1.as_slice()) else { return vec![] };
            if enroll.suite != Suite::Ed25519 || enroll.key != proved || self.window.redeem(now, enroll.code).is_err() {
                return vec![];
            }
            (self.enrolled, self.name) = (Some(proved), enroll.name.to_string());
        }
        let seed = 0x70 + self.sessions.len() as u8;
        let (msg2, session) = responder_write_msg2(pending, &ResponderRandomness::from_test_seeds([seed; 32], [seed + 1; 32]), b"").unwrap();
        let own = 0x00c0_ff00 + self.sessions.len() as u32;
        // Rekey is mandatory on HTP v2: an armed sender, a receiver that follows epochs.
        let mut tx = RecordTx::new(session.send.clone(), now, RekeyPolicy::DEFAULT);
        tx.arm();
        self.sessions.push(Sess { own, device: index, tx, rx: session.recv.into_record_rx(), server: Server::new(), request: vec![0; STREAM_MAX], answer: vec![0; MSG_MAX + BULK], commands: 0 });
        let mut out = vec![];
        assert!(htp_hs::chunk(htp_hs::RESPONSE, index, Some(own), msg2.as_slice(), |d| {
            out.push(d.to_vec());
            true
        }));
        out
    }

    fn record(&mut self, now: i64, d: &[u8]) -> Vec<Vec<u8>> {
        let own = u32::from_le_bytes(d[4..8].try_into().unwrap());
        let Some(s) = self.sessions.iter_mut().find(|s| s.own == own) else {
            self.dropped += 1;
            return vec![];
        };
        let mut plain = [0u8; FRAME_MAX];
        let Ok((kind, n)) = htp_rec::open_rx(&mut s.rx, own, d, &mut plain, now) else {
            self.dropped += 1;
            return vec![];
        };
        if kind != STORAGE {
            return vec![];
        }
        let mut out = vec![];
        let mut send = |s: &mut Sess, frame: &[u8]| {
            let mut d = vec![0u8; frame.len() + htp_rec::OVERHEAD];
            let n = htp_rec::seal_tx(&mut s.tx, s.device, STORAGE, frame, &mut d, now).unwrap();
            d.truncate(n);
            out.push(d);
        };
        let mut reply = [0u8; ACK];
        let Ok(t) = s.server.receive(now, &plain[..n], &mut s.request, &mut reply) else { return vec![] };
        if t.reply_len > 0 {
            send(s, &reply[..t.reply_len]);
        }
        if let Some((message, total)) = t.whole {
            let (answer, data_out) = s.answer.split_at_mut(MSG_MAX);
            let (msg, data) = s.request[..total].split_at(message);
            s.commands += 1;
            let r = self.core.handle(&mut self.fs, &Who(1), now as u64 / 1000, msg, data, answer, data_out).expect("a direct engine never waits");
            s.answer.copy_within(MSG_MAX..MSG_MAX + r.data, r.len);
            s.server.answer(r.len, r.len + r.data).unwrap();
        }
        let mut f = [0u8; FRAME_MAX];
        while let Ok(Some(n)) = s.server.poll(now, &s.answer, &mut f) {
            send(s, &f[..n]);
        }
        out
    }
}

/// The handshake's datagrams to the node, and the channel from its answer.
fn open(node: &mut Node, hello: &mut Hello, now: i64) -> Channel {
    let mut first = vec![];
    assert!(hello.datagrams(|d| {
        first.push(d.to_vec());
        true
    }));
    let mut channel = None;
    for d in first {
        for back in node.datagram(now, &d) {
            channel = hello.receive(now, &back, &mut []).unwrap();
        }
    }
    channel.expect("the node answered").0
}

/// One command and its answer on the device's session. The clock moves 250 ms a command, and to the next
/// deadline when nothing is on the way.
fn exchange(node: &mut Node, device: &mut Remote<Channel>, now: &mut i64, msg: &[u8], bulk: &[u8]) -> Result<(Vec<u8>, Vec<u8>), remote::Error> {
    *now += 250;
    let request = [msg, bulk].concat();
    device.begin(msg.len(), request.len())?;
    let (mut answer, mut out) = (vec![0u8; MSG_MAX + BULK], [0u8; DATAGRAM_MAX]);
    for _ in 0..100_000 {
        let mut up = vec![];
        while let Some(n) = device.send(*now, &request, &mut out)? {
            up.push(out[..n].to_vec());
        }
        let mut moved = !up.is_empty();
        while let Some(d) = up.pop() {
            for mut back in node.datagram(*now, &d) {
                moved = true;
                let Ok(r) = device.receive(*now, &mut back, &mut answer, &mut out) else { continue };
                if r.reply_len > 0 {
                    up.push(out[..r.reply_len].to_vec());
                }
                if let Event::Answer { message, total } = r.event {
                    return Ok((answer[..message].to_vec(), answer[message..total].to_vec()));
                }
            }
        }
        if !moved {
            *now = device.deadline().max(*now + 1);
        }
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

#[test]
fn a_device_pairs_stores_a_file_across_the_end_of_its_session_and_reads_it_back() {
    let mut node = node();
    let identity = KeyPair::from_seed(Seed::new([1; 32]));

    // Pairing: the QR code, the node's keys, the first handshake with the enrollment request.
    let pairing = Pairing::scan(&node.qr()).unwrap();
    let mut request = [0u8; KEY_DATAGRAM];
    pairing.request(&mut request).unwrap();
    let keys: NodeKeys = pairing.keys(&node.datagram(1_000, &request)[0]).unwrap();
    let mut hello = pairing.hello(&identity, &keys, &mut Counter(3), 0x1d0c_0de5, "Ana's phone").unwrap();
    let opened = 2_000;
    let mut device = open(&mut node, &mut hello, opened).storage();
    assert_eq!((node.enrolled.as_ref().map(|k| &k[..]), node.name.as_str()), (Some(identity.pk.as_ref()), "Ana's phone"));

    // The file: 4 chunks of 40 blocks, sent 16 blocks a command. The phone starts the upload seconds before
    // the session is 24 hours old (it has been due for renewal for an hour, and this shell did not act).
    let src = Chunks((0..4).map(|c| (0..40 * BLOCK).map(|i| (i as u8).wrapping_mul(31).wrapping_add(c).wrapping_add((i >> 12) as u8)).collect()).collect());
    let mut now = opened + SESSION_MS - 1_600;
    assert!(device.session().renew_due(opened + RENEW_MS) && device.session().renew_due(now) && !device.session().ended(now));
    let (mut msg, mut bulk) = (vec![0u8; 4096], vec![0u8; BULK]);
    let (transfer, token, client, sent_before) = {
        let mut source = Chunks(src.0.clone());
        let mut hashes = vec![[0u8; 32]; 4];
        let mut upload = Upload::new(Client::new(1), 7, 0, WINDOW, b"manifest", &mut hashes);
        let mut sent = 0;
        let end = loop {
            let s = upload.next(&mut source, &mut msg, &mut bulk).unwrap();
            match exchange(&mut node, &mut device, &mut now, &msg[..s.msg], &bulk[..s.bulk]) {
                Ok((answer, _)) => assert_eq!(upload.answer(&answer), Ok(Sent::More)),
                Err(e) => break e,
            }
            sent += 1;
        };
        // The session's life is over: the command is refused here, before anything is sent on old keys.
        assert_eq!(end, remote::Error::Record(htp_wire::Error::Exhausted));
        assert!(device.session().ended(now) && sent >= 4, "{sent} commands before the end");
        let (transfer, token) = upload.transfer().expect("the node began the transfer");
        (transfer, token.to_vec(), upload.client(), sent)
    };
    assert_eq!(node.sessions[0].commands, sent_before);

    // The next session: no QR code and no window (it closed when the code was spent), only the kept keys.
    assert!(!node.window.is_open(now));
    device.abandon();
    let mut hello = Hello::new(&identity, keys.node(), &mut Counter(9), 0x2e1d_1ef6, b"").unwrap();
    let mut device = open(&mut node, &mut hello, now).storage();
    assert_eq!(node.sessions.len(), 2);

    // The upload is taken up again: the node is asked what it has, and only the rest is sent.
    let mut source = Chunks(src.0.clone());
    let mut hashes = vec![[0u8; 32]; 4];
    let mut upload = Upload::resume(client, 7, 0, WINDOW, b"manifest", &mut hashes, transfer, &token).unwrap();
    let generation = loop {
        let s = upload.next(&mut source, &mut msg, &mut bulk).unwrap();
        let (answer, _) = exchange(&mut node, &mut device, &mut now, &msg[..s.msg], &bulk[..s.bulk]).unwrap();
        if let Sent::Done { generation } = upload.answer(&answer).unwrap() {
            break generation;
        }
    };
    assert_eq!(generation, 1);
    // 4 chunks of 40 blocks are 12 data commands, with a begin and a commit: 14 if nothing were sent twice.
    // Before the end: the begin, chunk 0 (3 commands) and 2 of chunk 1's 3. After: one question, chunk 1 from
    // its start, chunks 2 and 3, the commit. Taking up cost the question and the two parts sent again.
    assert_eq!((sent_before, node.sessions[1].commands), (6, 11));

    // Read back on the new session: the same bytes.
    let mut download = Download::new(upload.client(), 7, WINDOW);
    let mut chunks: Vec<Vec<u8>> = vec![];
    while let Some(s) = download.next(&mut msg).unwrap() {
        let (answer, data) = exchange(&mut node, &mut device, &mut now, &msg[..s.msg], &[]).unwrap();
        if let Got::Part { at, .. } = download.answer(&answer, &data).unwrap() {
            if at == 0 {
                chunks.push(vec![]);
            }
            chunks.last_mut().unwrap().extend(&data);
        }
    }
    assert!(chunks == src.0);
    // Nothing the node received failed to open, on either session.
    assert_eq!(node.dropped, 0);

    // A stranger with the same node keys (they are public) and no window: no session.
    let stranger = KeyPair::from_seed(Seed::new([9; 32]));
    let hello = Hello::new(&stranger, keys.node(), &mut Counter(5), 0x3333_3333, b"").unwrap();
    let mut answered = 0;
    assert!(hello.datagrams(|d| {
        answered += node.datagram(now, d).len();
        true
    }));
    assert_eq!((answered, node.sessions.len(), node.dropped), (0, 2, 1));
}
