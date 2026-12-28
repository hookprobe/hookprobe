// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Damaged copies of the frames of real exchanges into both ends of `hsp-link` (`testkit/mutate.rs`).
//!
//! The frames travel inside a session's sealed records, so the sender here is the other end of the session
//! itself: a device that sends the node what it likes, or a node that does so to a device. Neither can be
//! allowed to make the other end panic, write outside a buffer, loop, or hand its caller a message that was
//! not put together from parts it took for that exchange.
//!
//! Beyond not panicking, each end holds to this:
//! - **A whole message is made of the parts taken for it.** Every byte of it came from a part of the same
//!   exchange that the end accepted; nothing is left over from an exchange before. It is given once.
//! - **What goes back is a frame of the exchange under way**: an acknowledgement, or a part of the answer.
//! - **A call to send ends.** `poll` gives `None` after a bounded number of frames.
//! - **The node's exchange number never goes down.**
//!
//! Not a coverage-guided fuzzer: see the mutator's own note.
#[path = "../../testkit/mutate.rs"]
mod mutate;

use hsp_link::{kind, Call, Frame, Path, Server, ACK, FRAME_MAX, PART, PARTS, STREAM_MAX};

/// A pattern that says which exchange and which place a byte came from.
fn pattern(exchange: u32, len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(exchange as u8).wrapping_add(salt)).collect()
}

/// One honest exchange between a call and a server, with nothing lost: every frame each end sent.
fn honest(server: &mut Server, exchange: u32, message: usize, total: usize, answer: (usize, usize)) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let request = pattern(exchange, total, 1);
    let reply_bytes = pattern(exchange, answer.1, 2);
    let mut call = Call::new(exchange, message, total, Path::new()).unwrap();
    let (mut at_node, mut at_device) = (vec![0u8; STREAM_MAX], vec![0u8; STREAM_MAX]);
    let (mut to_node, mut to_device): (Vec<Vec<u8>>, Vec<Vec<u8>>) = (vec![], vec![]);
    let (mut out, mut reply) = ([0u8; FRAME_MAX], [0u8; ACK]);
    let mut done = false;
    for now in 0..2000i64 {
        let mut for_node = vec![];
        while let Some(n) = call.poll(now, &request, &mut out).unwrap() {
            for_node.push(out[..n].to_vec());
        }
        let mut for_device = vec![];
        for f in &for_node {
            let t = server.receive(now, f, &mut at_node, &mut reply).unwrap();
            if t.reply_len > 0 {
                for_device.push(reply[..t.reply_len].to_vec());
            }
            if let Some((m, n)) = t.whole {
                assert_eq!((m, &at_node[..n]), (message, &request[..]));
                server.answer(answer.0, answer.1).unwrap();
            }
        }
        while let Some(n) = server.poll(now, &reply_bytes, &mut out).unwrap() {
            for_device.push(out[..n].to_vec());
        }
        to_node.extend(for_node);
        for f in &for_device {
            let t = call.receive(now, f, &mut at_device, &mut reply).unwrap();
            if t.reply_len > 0 {
                let ack = reply[..t.reply_len].to_vec();
                server.receive(now, &ack, &mut at_node, &mut [0u8; ACK]).unwrap();
                to_node.push(ack);
            }
            if let Some((m, n)) = t.whole {
                assert_eq!((m, &at_device[..n]), (answer.0, &reply_bytes[..]));
                done = true;
            }
        }
        to_device.extend(for_device);
        if done && server.deadline().is_none() {
            return (to_node, to_device);
        }
    }
    panic!("an honest exchange did not end");
}

/// The frames of several honest exchanges, small and large, in each direction.
fn frames() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut server = Server::new();
    let (mut to_node, mut to_device) = (vec![], vec![]);
    let shapes = [(1usize, 1usize, (2usize, 2usize)), (40, 40 + 3 * PART, (10, 10)), (300, PART, (5, 5 + 2 * PART + 17)), (20, 2 * PART + 1, (900, PART + 1)), (64, 9 * PART, (64, 12 * PART))];
    for (i, (message, total, answer)) in shapes.into_iter().enumerate() {
        let (n, d) = honest(&mut server, 1 + i as u32, message, total, answer);
        to_node.extend(n);
        to_device.extend(d);
    }
    (to_node, to_device)
}

/// The parts an end has accepted for the exchange under way, by index: every version of each.
#[derive(Default)]
struct Parts(Vec<Vec<Vec<u8>>>);

impl Parts {
    fn clear(&mut self) {
        self.0.clear();
    }

    fn note(&mut self, index: u8, bytes: &[u8]) {
        let i = usize::from(index);
        if self.0.len() <= i {
            self.0.resize(i + 1, vec![]);
        }
        self.0[i].push(bytes.to_vec());
    }

    /// Whether `whole` is one accepted version of part 0, then one of part 1, and so on, with nothing over.
    fn made(&self, whole: &[u8]) -> bool {
        let mut at = 0;
        for versions in &self.0 {
            let Some(v) = versions.iter().find(|v| whole.get(at..at + v.len()) == Some(&v[..])) else { return false };
            at += v.len();
            if at == whole.len() {
                return true;
            }
        }
        false
    }
}

#[test]
fn a_device_cannot_make_the_node_hand_on_what_it_did_not_send_whole() {
    let (to_node, _) = frames();
    let mut server = Server::new();
    let mut request = vec![0xee_u8; STREAM_MAX];
    let answer = pattern(0, STREAM_MAX, 3);
    let (mut parts, mut reply, mut out) = (Parts::default(), [0u8; ACK], [0u8; FRAME_MAX]);
    let (mut now, mut wholes, mut highest) = (0i64, 0usize, 0u32);
    let mut rng = mutate::Rng::new(77);
    let (accepted, refused) = mutate::run(0x4c4e_4b01, &to_node, |d| {
        now += 1;
        let before = server.exchange();
        let taken = server.receive(now, d, &mut request, &mut reply);
        assert!(server.exchange() >= before, "the node's exchange number went down");
        highest = highest.max(server.exchange());
        if server.exchange() != before {
            parts.clear();
        }
        let ok = match taken {
            Ok(t) => {
                if let Ok(Frame::Part { answer: false, index, bytes, .. }) = Frame::parse(d) {
                    parts.note(index, bytes);
                }
                if t.reply_len > 0 {
                    assert_eq!(t.reply_len, ACK);
                    assert!(matches!(Frame::parse(&reply[..ACK]), Ok(Frame::Ack { answer: false, exchange, .. }) if exchange == server.exchange()), "a reply that is not this exchange's acknowledgement");
                }
                if let Some((message, total)) = t.whole {
                    wholes += 1;
                    assert!(message <= total && total >= 1 && total <= STREAM_MAX, "{message} of {total}");
                    assert!(parts.made(&request[..total]), "a whole request of {total} bytes that is not the parts taken for exchange {}", server.exchange());
                    parts.clear();
                    // Answer it, with a size the device does not choose.
                    let n = 1 + rng.below(STREAM_MAX);
                    server.answer(rng.below(n + 1).min(usize::from(u16::MAX)), n).unwrap();
                }
                true
            }
            Err(_) => false,
        };
        // Whatever came, sending ends, and what is sent is a part of this exchange's answer.
        let mut sent = 0;
        while let Ok(Some(n)) = server.poll(now, &answer, &mut out) {
            sent += 1;
            assert!(sent <= 4 * PARTS, "poll does not end");
            assert!(n <= FRAME_MAX);
            assert!(matches!(Frame::parse(&out[..n]), Ok(Frame::Part { answer: true, exchange, .. }) if exchange == server.exchange()), "sent something that is not a part of this exchange's answer");
        }
        if rng.below(4000) == 0 {
            server = Server::new();
            parts.clear();
        }
        ok
    });
    assert!(accepted > 0 && refused > 0 && wholes > 0, "{accepted} accepted, {refused} refused, {wholes} whole requests");
    let _ = highest;
}

#[test]
fn a_node_cannot_make_a_device_take_an_answer_it_did_not_send_whole() {
    let (_, to_device) = frames();
    // The device's call is for one of the exchanges the frames are of, so many of them belong to it.
    let new_call = |rng: &mut mutate::Rng| {
        let exchange = 1 + rng.below(6) as u32;
        let total = 1 + rng.below(4 * PART);
        (exchange, pattern(exchange, total, 1), Call::new(exchange, rng.below(total + 1).min(1000), total, Path::new()).unwrap())
    };
    let mut rng = mutate::Rng::new(78);
    let (mut exchange, mut request, mut call) = new_call(&mut rng);
    let mut answer = vec![0xee_u8; STREAM_MAX];
    let (mut parts, mut reply, mut out) = (Parts::default(), [0u8; ACK], [0u8; FRAME_MAX]);
    let (mut now, mut wholes, mut given) = (0i64, 0usize, false);
    let (accepted, refused) = mutate::run(0x4c4e_4b02, &to_device, |d| {
        now += 1;
        let ok = match call.receive(now, d, &mut answer, &mut reply) {
            Ok(t) => {
                if let Ok(Frame::Part { answer: true, index, bytes, .. }) = Frame::parse(d) {
                    parts.note(index, bytes);
                }
                if t.reply_len > 0 {
                    assert_eq!(t.reply_len, ACK);
                    assert!(matches!(Frame::parse(&reply[..ACK]), Ok(Frame::Ack { answer: true, exchange: e, .. }) if e == exchange), "a reply that is not this call's acknowledgement");
                }
                if let Some((message, total)) = t.whole {
                    assert!(!given, "the answer was given twice");
                    given = true;
                    wholes += 1;
                    assert!(message <= total && total >= 1 && total <= STREAM_MAX, "{message} of {total}");
                    assert!(parts.made(&answer[..total]), "a whole answer of {total} bytes that is not the parts taken for exchange {exchange}");
                }
                true
            }
            Err(_) => false,
        };
        let mut sent = 0;
        while let Ok(Some(n)) = call.poll(now, &request, &mut out) {
            sent += 1;
            assert!(sent <= 4 * PARTS, "poll does not end");
            assert!(matches!(Frame::parse(&out[..n]), Ok(Frame::Part { answer: false, exchange: e, .. }) if e == exchange), "sent something that is not a part of this call's request");
        }
        if given || rng.below(600) == 0 {
            (exchange, request, call) = new_call(&mut rng);
            parts.clear();
            given = false;
        }
        ok
    });
    assert!(accepted > 0 && refused > 0 && wholes > 0, "{accepted} accepted, {refused} refused, {wholes} whole answers");
    let _ = kind::ANSWER;
}
