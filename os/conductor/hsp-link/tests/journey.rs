// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One device's whole way, with nothing replaced by a shortcut: it pairs from the QR code, opens a session,
//! sends a file through the client core, the session reaches its 24 hours in the middle of the upload, the
//! device opens the next session on the keys it kept, takes the upload up again and reads the file back.
//!
//! The device's side is the library code a shell would call (`pairing`, `connect`, `remote`, `hsp-client`).
//! The node is played here from the pieces a node has: `pair::Window`, the responder and the record functions
//! of `htp-noise` (the crate the kernel links), `hsp_link::Server`, and the command core on the storage engine.
use ed25519_compact::{KeyPair, Seed};
use hpsf::BLOCK;
use hsp_client::{Client, Download, Got, Sent, Source, Upload};
use hsp_link::connect::{Channel, Hello, RENEW_MS, SESSION_MS};
use hsp_link::pairing::{NodeKeys, Pairing, KEY_DATAGRAM};
use hsp_link::remote::{self, Event, Remote, DATAGRAM_MAX};

mod common;
use common::{node, Counter, Node, BULK, MSG_MAX, WINDOW};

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
