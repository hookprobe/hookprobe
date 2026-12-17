// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The device opens a session and runs a storage command over it, against the responder half of the same
//! `htp-noise` crate the kernel links. The node's record layer in this test is `htp-wire`'s, from the two keys
//! of the responder's session, so the device's records (`htp-noise`) and the node's (`htp-wire`) must agree.
use ed25519_compact::{KeyPair, Seed};
use hsp_link::connect::{Channel, Error as ConnectError, Hello, HELLO_DATAGRAM_MAX};
use hsp_link::remote::{self, Event, Remote, DATAGRAM_MAX};
use hsp_link::*;
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{hs_chunk, responder_read_msg1, responder_write_msg2, HsReasm, NoiseErr, ResponderRandomness, ResponderStatic};
use htp_wire::{Header, Inner, Kind, Session, BODY, HEADER, OVERHEAD};

/// Not random: a counter, so a failure repeats. `left` bytes, then it fails closed.
struct Counter {
    at: u8,
    left: usize,
}
impl EntropySource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        if out.len() > self.left {
            return Err(EntropyError::Unavailable);
        }
        self.left -= out.len();
        for b in out {
            self.at = self.at.wrapping_mul(13).wrapping_add(7);
            *b = self.at;
        }
        Ok(())
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}
fn entropy(seed: u8) -> Counter {
    Counter { at: seed, left: usize::MAX }
}

const DEVICE: u32 = 0x1d0c_0de5;
const NODE: u32 = 0x00c0_ffee;

fn identity(seed: u8) -> KeyPair {
    KeyPair::from_seed(Seed::new([seed; 32]))
}
fn node_static(seed: u8) -> ResponderStatic {
    ResponderStatic::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
}

/// The node's half of the handshake, with the framing of the specification's section 5 written out here by hand,
/// on purpose: the device's side calls `htp_noise::htp_hs` (the kernel's code), so this is the second, separate
/// reading of the same bytes. msg1 from type 1 datagrams, msg2 as type 2 datagrams.
fn respond(node: &ResponderStatic, enrolled: &KeyPair, hello: &[Vec<u8>], payload2: &[u8]) -> Result<(Vec<Vec<u8>>, Session<()>, Vec<u8>), NoiseErr> {
    let (out, session, payload1) = respond_noise(node, enrolled, hello, payload2)?;
    // The node's records are htp-wire's, on the two keys of its session.
    let records = Session::new(NODE, DEVICE, session.send.key_for_test(), session.recv.key_for_test(), (), 0);
    Ok((out, records, payload1))
}

/// As [`respond`], giving the node's session as `htp-noise` holds it.
fn respond_noise(node: &ResponderStatic, enrolled: &KeyPair, hello: &[Vec<u8>], payload2: &[u8]) -> Result<(Vec<Vec<u8>>, htp_noise::Session, Vec<u8>), NoiseErr> {
    let mut reasm = HsReasm::new();
    let mut whole = None;
    let mut index = 0;
    for d in hello {
        let head = Header::decode(d).unwrap();
        assert_eq!(head.kind, Kind::Init);
        assert!(d.len() <= HELLO_DATAGRAM_MAX);
        index = head.index;
        whole = reasm.feed(&d[HEADER..]).unwrap();
    }
    whole.expect("msg1 is whole");
    let pending = responder_read_msg1(node, &enrolled.pk, reasm.message())?;
    let payload1 = pending.payload1.as_slice().to_vec();
    let (msg2, session) = responder_write_msg2(pending, &ResponderRandomness::from_test_seeds([0x71; 32], [0x72; 32]), payload2).unwrap();
    let mut out = Vec::new();
    assert!(hs_chunk(msg2.as_slice(), |fragment| {
        let mut d = vec![0u8; HEADER];
        let mut head = [0u8; HEADER];
        Header { kind: Kind::Response, index }.encode(&mut head);
        d.copy_from_slice(&head);
        d.extend_from_slice(&NODE.to_le_bytes());
        d.extend_from_slice(fragment);
        out.push(d);
        true
    }));
    assert_eq!(index, DEVICE);
    Ok((out, session, payload1))
}

fn hello_datagrams(hello: &Hello) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    assert!(hello.datagrams(|d| {
        v.push(d.to_vec());
        true
    }));
    v
}

/// A whole handshake: the device's channel and the node's records.
fn opened() -> (Channel, Session<()>) {
    let (dev, node) = (identity(1), node_static(0x20));
    let mut hello = Hello::new(&dev, &node.public(), &mut entropy(3), DEVICE, b"").unwrap();
    let (answer, records, _) = respond(&node, &dev, &hello_datagrams(&hello), b"").unwrap();
    let mut channel = None;
    for d in &answer {
        channel = hello.receive(0, d, &mut []).unwrap();
    }
    (channel.expect("msg2 was whole").0, records)
}

#[test]
fn a_device_opens_a_session_and_a_command_crosses_it() {
    let (dev, node) = (identity(1), node_static(0x20));
    let mut hello = Hello::new(&dev, &node.public(), &mut entropy(3), DEVICE, b"from the device").unwrap();
    let first = hello_datagrams(&hello);
    // msg1 is about 2,480 bytes: three datagrams, each within the size the specification gives. Sent again,
    // the bytes are the same.
    assert_eq!(first.len(), 3);
    assert!(first.iter().all(|d| d.len() <= 1036));
    assert_eq!(first, hello_datagrams(&hello));
    assert_eq!(hello.index(), DEVICE);

    let (answer, mut records, payload1) = respond(&node, &dev, &first, b"from the node").unwrap();
    assert_eq!(payload1, b"from the device");
    let mut payload2 = [0u8; 64];
    let mut got = None;
    for (i, d) in answer.iter().enumerate() {
        let r = hello.receive(0, d, &mut payload2).unwrap();
        assert_eq!(r.is_some(), i + 1 == answer.len());
        got = r;
    }
    let (channel, n) = got.unwrap();
    assert_eq!(&payload2[..n], b"from the node");
    assert_eq!(channel.indices(), (DEVICE, NODE));
    assert_eq!(hello.receive(0, &answer[0], &mut payload2).err(), Some(ConnectError::Over));

    // A storage command of several parts up, and an answer of several parts down. The device's end is the
    // library's; the node's is `Server` on htp-wire records.
    let mut device: Remote<Channel> = channel.storage();
    let request: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
    let reply: Vec<u8> = (0..3000u32).map(|i| (i * 11) as u8).collect();
    let (mut server, mut request_buf, mut answer_buf) = (Server::new(), vec![0u8; 8192], vec![0u8; 8192]);
    let (mut out, mut back) = ([0u8; DATAGRAM_MAX], [0u8; DATAGRAM_MAX]);
    device.begin(40, request.len()).unwrap();
    let mut answered = None;
    let mut to_device: Vec<Vec<u8>> = Vec::new();
    for now in 0..200 {
        while let Some(n) = device.send(now, &request, &mut out).unwrap() {
            let mut d = out[..n].to_vec();
            let len = records.rx.open(now, &mut d).expect("the node opens the device's record");
            let Ok(Inner::Storage(frame)) = Inner::parse(&d[BODY..BODY + len]) else { panic!("not a storage record") };
            let mut ack = [0u8; ACK];
            let t = server.receive(now, frame, &mut request_buf, &mut ack).unwrap();
            if t.reply_len > 0 {
                to_device.push(ack[..t.reply_len].to_vec());
            }
            if let Some((message, total)) = t.whole {
                assert_eq!((message, &request_buf[..total]), (40, &request[..]));
                server.answer(20, reply.len()).unwrap();
            }
        }
        let mut part = [0u8; FRAME_MAX];
        while let Some(n) = server.poll(now, &reply, &mut part).unwrap() {
            to_device.push(part[..n].to_vec());
        }
        for frame in to_device.drain(..) {
            let mut d = vec![0u8; 1 + frame.len() + OVERHEAD];
            d[BODY] = 3;
            d[BODY + 1..BODY + 1 + frame.len()].copy_from_slice(&frame);
            let n = records.seal(now, &mut d, 1 + frame.len()).unwrap();
            // A copy with one bit changed does not open; the true one opens once.
            let mut bad = d[..n].to_vec();
            bad[n - 1] ^= 1;
            assert_eq!(device.receive(now, &mut bad, &mut answer_buf, &mut back).err(), Some(remote::Error::Record(htp_wire::Error::Auth)));
            let mut again = d[..n].to_vec();
            let r = device.receive(now, &mut d[..n], &mut answer_buf, &mut back).unwrap();
            let (event, reply_len) = (r.event, r.reply_len);
            if let Event::Answer { message, total } = event {
                answered = Some((message, total));
            }
            if reply_len > 0 {
                let mut d = back[..reply_len].to_vec();
                let len = records.rx.open(now, &mut d).unwrap();
                let Ok(Inner::Storage(frame)) = Inner::parse(&d[BODY..BODY + len]) else { panic!("not a storage record") };
                let _ = server.receive(now, frame, &mut request_buf, &mut [0u8; ACK]);
            }
            assert_eq!(device.receive(now, &mut again, &mut answer_buf, &mut back).err(), Some(remote::Error::Record(htp_wire::Error::Replay)));
        }
        if answered.is_some() {
            break;
        }
    }
    assert_eq!(answered, Some((20, reply.len())));
    assert_eq!(&answer_buf[..reply.len()], &reply[..]);
}

#[test]
fn what_is_not_the_nodes_answer_opens_nothing() {
    let (dev, node) = (identity(1), node_static(0x20));
    let mut hello = Hello::new(&dev, &node.public(), &mut entropy(3), DEVICE, b"").unwrap();
    let (answer, _, _) = respond(&node, &dev, &hello_datagrams(&hello), b"").unwrap();
    let not_ours = |hello: &mut Hello, d: &[u8]| assert_eq!(hello.receive(0, d, &mut []).err(), Some(ConnectError::NotOurs));

    // Another type, another index, reserved bytes set, too short, a node index of 0: dropped, the handshake stands.
    let mut d = answer[0].clone();
    d[0] = 1;
    not_ours(&mut hello, &d);
    let mut d = answer[0].clone();
    d[4] ^= 1;
    not_ours(&mut hello, &d);
    let mut d = answer[0].clone();
    d[2] = 1;
    not_ours(&mut hello, &d);
    not_ours(&mut hello, &answer[0][..HEADER + 3]);
    let mut d = answer[0].clone();
    d[HEADER..HEADER + 4].fill(0);
    not_ours(&mut hello, &d);
    // After the first true fragment, one naming another node index is dropped.
    assert_eq!(hello.receive(0, &answer[0], &mut []).map(|c| c.is_some()), Ok(false));
    let mut d = answer[1].clone();
    d[HEADER] ^= 1;
    not_ours(&mut hello, &d);
    // A fragment that does not fit (another total length) begins the reassembly again; the true ones then
    // still open the session.
    let mut d = answer[1].clone();
    d[HEADER + 4] ^= 1;
    not_ours(&mut hello, &d);
    let mut channel = None;
    for d in &answer {
        channel = hello.receive(0, d, &mut []).unwrap();
    }
    assert!(channel.is_some());

    // msg2 with one bit changed, at a few places across it: the handshake fails and is over. No channel.
    for (which, at) in [(0, HEADER + 8 + 5), (0, 700), (1, 60), (answer.len() - 1, answer[answer.len() - 1].len() - 1)] {
        let mut hello = Hello::new(&dev, &node.public(), &mut entropy(3), DEVICE, b"").unwrap();
        let (mut answer, _, _) = respond(&node, &dev, &hello_datagrams(&hello), b"").unwrap();
        answer[which][at] ^= 0x04;
        let mut end = None;
        for d in &answer {
            end = Some(hello.receive(0, d, &mut []).map(|c| c.is_some()));
        }
        assert!(matches!(end, Some(Err(ConnectError::Handshake(_)))), "datagram {which}, byte {at}: {end:?}");
        assert_eq!(hello.receive(0, &answer[0], &mut []).err(), Some(ConnectError::Over));
    }

    // A node with other static keys than the device holds cannot read msg1; a device the node did not enrol
    // is refused by it. Neither gets an answer.
    let hello = Hello::new(&dev, &node_static(0x50).public(), &mut entropy(3), DEVICE, b"").unwrap();
    assert_eq!(respond(&node, &dev, &hello_datagrams(&hello), b"").err(), Some(NoiseErr::AeadAuth));
    let hello = Hello::new(&identity(9), &node.public(), &mut entropy(3), DEVICE, b"").unwrap();
    assert_eq!(respond(&node, &dev, &hello_datagrams(&hello), b"").err(), Some(NoiseErr::UnenrolledIdentity));

    // No randomness, or not enough of it: no handshake, and nothing was written. An index of 0 is refused.
    for left in [0, 31, 32, 127] {
        let r = Hello::new(&dev, &node.public(), &mut Counter { at: 3, left }, DEVICE, b"");
        assert_eq!(r.err(), Some(ConnectError::Entropy(EntropyError::Unavailable)), "{left} bytes");
    }
    assert_eq!(Hello::new(&dev, &node.public(), &mut entropy(3), 0, b"").err(), Some(ConnectError::Refused));
    // Two handshakes with different randomness share no byte run of msg1's first fragment body.
    let a = hello_datagrams(&Hello::new(&dev, &node.public(), &mut entropy(3), DEVICE, b"").unwrap());
    let b = hello_datagrams(&Hello::new(&dev, &node.public(), &mut entropy(4), DEVICE, b"").unwrap());
    assert_ne!(a[0][HEADER + 4..HEADER + 36], b[0][HEADER + 4..HEADER + 36]);
}

#[test]
fn the_channel_and_htp_wire_write_the_same_records_both_ways() {
    let (channel, mut records) = opened();
    let binding = *channel.binding();
    assert_ne!(binding, [0; 32]);
    let mut device = channel.storage();
    let (mut out, mut answer) = ([0u8; DATAGRAM_MAX], [0u8; 64]);
    // Device to node: a keepalive after 25 s of silence, opened by htp-wire.
    assert_eq!(device.send(0, &[], &mut out), Ok(None));
    let n = device.send(htp_wire::KEEPALIVE_MS, &[], &mut out).unwrap().unwrap();
    let header = Header::decode(&out[..n]).unwrap();
    assert_eq!((header.kind, header.index), (Kind::Transport, NODE));
    let len = records.rx.open(0, &mut out[..n]).unwrap();
    assert_eq!(Inner::parse(&out[BODY..BODY + len]), Ok(Inner::Keepalive));
    // Node to device: a control message sealed by htp-wire, opened by the channel.
    let mut d = [0u8; 2 + OVERHEAD];
    d[BODY..BODY + 2].copy_from_slice(&[2, 0xa0]);
    let n = records.seal(0, &mut d, 2).unwrap();
    let mut other = d;
    let r = device.receive(0, &mut d[..n], &mut answer, &mut out).unwrap();
    assert_eq!(r.event, Event::Control(&[0xa0]));
    // A record for another index is not this session's.
    other[4] ^= 1;
    assert_eq!(device.receive(0, &mut other[..n], &mut answer, &mut out).err(), Some(remote::Error::Record(htp_wire::Error::NoSession)));
}

/// The kernel's own record functions (`htp_noise::htp_rec`, what the node calls) against the device's channel,
/// both ways, in the first key epoch.
#[test]
fn the_kernels_record_functions_and_the_channel_agree() {
    use htp_noise::htp_rec;
    let (dev, node) = (identity(1), node_static(0x20));
    let mut hello = Hello::new(&dev, &node.public(), &mut entropy(3), DEVICE, b"").unwrap();
    let (answer, mut session, _) = respond_noise(&node, &dev, &hello_datagrams(&hello), b"").unwrap();
    let mut channel = None;
    for d in &answer {
        channel = hello.receive(0, d, &mut []).unwrap();
    }
    let mut device = channel.unwrap().0.storage();
    let mut window = session.recv.into_anti_replay();
    let (mut out, mut answer, mut plain) = ([0u8; DATAGRAM_MAX], [0u8; 64], [0u8; 64]);
    // Device to node: a keepalive is one byte, 0, and nothing after it.
    assert_eq!(device.send(0, &[], &mut out), Ok(None));
    let n = device.send(htp_wire::KEEPALIVE_MS, &[], &mut out).unwrap().unwrap();
    assert_eq!(htp_rec::open(&mut window, NODE, &out[..n], &mut plain), Ok((0, 0)));
    assert_eq!(htp_rec::open(&mut window, NODE, &out[..n], &mut plain), Err(NoiseErr::Replay));
    // Node to device: a control message (type 2).
    let mut d = [0u8; 64];
    let n = htp_rec::seal(&mut session.send, DEVICE, 2, &[0xa0], &mut d).unwrap();
    assert_eq!(device.receive(0, &mut d[..n], &mut answer, &mut out).unwrap().event, Event::Control(&[0xa0]));
    // Only the first epoch: `htp_rec` reads and writes on one key. After the channel's first key change (an hour,
    // 1 GiB or 2^20 records, specification section 4) the node must open with `RecordRx`, as the G19 tunnel does.
}

/// A session lives 24 hours: the device is told an hour before, goes on working until the end, and then seals
/// nothing. The node here opens with the record layer that follows key changes, as the specification requires.
#[test]
fn a_session_ends_after_24_hours_and_says_so_an_hour_before() {
    use hsp_link::connect::{RENEW_MS, SESSION_MS};
    use htp_noise::{RecordTx, RekeyPolicy};
    let (dev, node) = (identity(1), node_static(0x20));
    let mut hello = Hello::new(&dev, &node.public(), &mut entropy(3), DEVICE, b"").unwrap();
    let (answer, session, _) = respond_noise(&node, &dev, &hello_datagrams(&hello), b"").unwrap();
    let mut channel = None;
    for d in &answer {
        channel = hello.receive(1_000, d, &mut []).unwrap();
    }
    let mut device = channel.unwrap().0.storage();
    let (mut node_rx, mut node_tx) = (session.recv.into_record_rx(), RecordTx::new(session.send.clone(), 1_000, RekeyPolicy::DEFAULT));
    node_tx.arm();
    let (mut out, mut reply, mut plain) = ([0u8; DATAGRAM_MAX], [0u8; 64], [0u8; 64]);
    // The node opens a keepalive of the device's at `now`: a record of one byte, 0.
    let mut heard = |device: &mut Remote<Channel>, now: i64| -> Result<bool, remote::Error> {
        let Some(n) = device.send(now, &[], &mut out)? else { return Ok(false) };
        Ok(node_rx.open(&out[..HEADER], &out[HEADER..n], &mut plain, now) == Ok(1) && plain[0] == 0)
    };
    // The session was opened at 1,000 ms; its age counts from there.
    assert!(!device.session().renew_due(1_000 + RENEW_MS - 1));
    assert_eq!(heard(&mut device, 1_000 + RENEW_MS - 1), Ok(true));
    // Due: the old session still works, across the key changes of 23 hours.
    assert!(device.session().renew_due(1_000 + RENEW_MS) && !device.session().ended(1_000 + RENEW_MS));
    assert_eq!(heard(&mut device, 1_000 + RENEW_MS + 30_000), Ok(true));
    assert_eq!(heard(&mut device, 1_000 + SESSION_MS - 1), Ok(true));
    // Over: nothing more is sealed, a keepalive or a command.
    assert!(device.session().ended(1_000 + SESSION_MS));
    assert_eq!(heard(&mut device, 1_000 + SESSION_MS + 30_000), Err(remote::Error::Record(htp_wire::Error::Exhausted)));
    device.begin(4, 4).unwrap();
    assert_eq!(device.send(1_000 + SESSION_MS + 30_000, b"late", &mut out), Err(remote::Error::Record(htp_wire::Error::Exhausted)));
    // What the node still had on the way is opened: an answer is not lost to the hour of the clock.
    let mut head = [0u8; HEADER];
    Header { kind: Kind::Transport, index: DEVICE }.encode(&mut head);
    let mut d = [0u8; 64];
    d[..HEADER].copy_from_slice(&head);
    let n = HEADER + node_tx.seal(&head, &[2, 0xa0], &mut d[HEADER..], 1_000 + SESSION_MS).unwrap();
    assert_eq!(device.receive(1_000 + SESSION_MS + 30_000, &mut d[..n], &mut reply, &mut out).unwrap().event, Event::Control(&[0xa0]));
    // A clock that went back does not make the session new again, nor end it.
    assert!(!device.session().renew_due(0) && !device.session().ended(i64::MIN));
}

/// A node under load answers msg1 with a cookie instead of reading it. The device sends the same msg1 again
/// with the cookie in every datagram, no more often than once a second, and the handshake then completes.
#[test]
fn a_cookie_reply_is_answered_with_the_same_msg1_carrying_it() {
    use hsp_link::connect::COOKIE_RETRY_MS;
    use htp_noise::htp_hs::{self, Hs};
    let (dev, node) = (identity(1), node_static(0x20));
    let mut hello = Hello::new(&dev, &node.public(), &mut entropy(3), DEVICE, b"").unwrap();
    let first = hello_datagrams(&hello);
    assert_eq!(hello.retry_at(), None);
    assert!(!hello.resend(0, |_| panic!("nothing asked for a retry")));

    // What is not a cookie for this handshake changes nothing: another index, a wrong length, a reserved byte.
    let cookie = [0xc7; htp_hs::COOKIE_LEN];
    let reply = htp_hs::cookie_reply(DEVICE, &cookie);
    let mut flagged = reply;
    flagged[1] = 1;
    for d in [&htp_hs::cookie_reply(DEVICE ^ 1, &cookie)[..], &reply[..23], &flagged[..]] {
        assert_eq!(hello.receive(100, d, &mut []).err(), Some(ConnectError::NotOurs));
        assert_eq!(hello.retry_at(), None);
    }

    // The node's cookie: msg1 goes out again at once, the same bytes, each datagram carrying the cookie.
    assert!(matches!(hello.receive(100, &reply, &mut []), Ok(None)));
    assert_eq!(hello.retry_at(), Some(100));
    let mut again = Vec::new();
    assert!(hello.resend(100, |d| {
        again.push(d.to_vec());
        true
    }));
    assert_eq!((hello.retry_at(), again.len()), (None, first.len()));
    let mut reasm = htp_noise::HsReasm::new();
    for (d, plain) in again.iter().zip(&first) {
        assert!(d.len() <= HELLO_DATAGRAM_MAX && d.len() == plain.len() + htp_hs::COOKIE_LEN);
        // A reader that does not know the flag refuses the datagram rather than misread it.
        assert_eq!(htp_hs::parse(d), None);
        let Some(Hs::Init { index: DEVICE, cookie: Some(c), chunk }) = htp_hs::parse_any(d) else { panic!("not a type 1 with a cookie") };
        assert_eq!((c, chunk), (cookie, &plain[HEADER..]));
        reasm.feed(chunk).unwrap();
    }

    // A second cookie inside the second (the first was forged, or the node's key changed): the newest one is
    // carried, and the retry waits for the second to pass. More replies do not move it further.
    let newer = [0x3d; htp_hs::COOKIE_LEN];
    assert!(matches!(hello.receive(150, &htp_hs::cookie_reply(DEVICE, &newer), &mut []), Ok(None)));
    assert!(matches!(hello.receive(900, &htp_hs::cookie_reply(DEVICE, &newer), &mut []), Ok(None)));
    assert_eq!(hello.retry_at(), Some(100 + COOKIE_RETRY_MS));
    assert!(!hello.resend(100 + COOKIE_RETRY_MS - 1, |_| panic!("too soon")));
    let mut third = Vec::new();
    assert!(hello.resend(100 + COOKIE_RETRY_MS, |d| {
        third.push(d.to_vec());
        true
    }));
    assert!(third.iter().all(|d| d[HEADER..HEADER + htp_hs::COOKIE_LEN] == newer));
    // A timeout's resend carries the cookie too.
    assert_eq!(hello_datagrams(&hello), third);

    // The node, satisfied, reads msg1 (the same one) and answers; the session opens.
    let pending = responder_read_msg1(&node, &dev.pk, reasm.message()).unwrap();
    let (msg2, session) = responder_write_msg2(pending, &ResponderRandomness::from_test_seeds([0x71; 32], [0x72; 32]), b"").unwrap();
    let mut answer = Vec::new();
    assert!(htp_hs::chunk(htp_hs::RESPONSE, DEVICE, Some(NODE), msg2.as_slice(), |d| {
        answer.push(d.to_vec());
        true
    }));
    // Once msg2 is arriving, a cookie is not the node's answer and asks for nothing.
    assert!(matches!(hello.receive(2_000, &answer[0], &mut []), Ok(None)));
    assert!(matches!(hello.receive(2_000, &reply, &mut []), Ok(None)));
    assert_eq!(hello.retry_at(), None);
    let mut channel = None;
    for d in &answer[1..] {
        channel = hello.receive(2_000, d, &mut []).unwrap();
    }
    let mut device = channel.expect("msg2 was whole").0.storage();
    let (mut out, mut plain) = ([0u8; DATAGRAM_MAX], [0u8; 8]);
    let n = device.send(2_000 + htp_wire::KEEPALIVE_MS, &[], &mut out).unwrap().unwrap();
    assert_eq!(htp_noise::htp_rec::open_rx(&mut session.recv.into_record_rx(), NODE, &out[..n], &mut plain, 2_000 + htp_wire::KEEPALIVE_MS), Ok((0, 0)));
    // Over: no retry on a finished handshake.
    assert!(!hello.resend(10_000, |_| panic!("the handshake is over")));
}
