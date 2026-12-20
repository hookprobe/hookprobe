// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `Device` keeps a device's sessions by itself: it opens the first, sends the handshake again to a silent
//! node, answers a cookie, opens the next session an hour before the end and moves to it between two commands.
//! The test only carries datagrams and moves the clock, as a shell would.
use ed25519_compact::{KeyPair, Seed};
use hsp_client::Client;
use hsp_link::connect;
use hsp_link::device::{Device, Error, HELLO_TRIES, OUT_MAX, QUIET_MS};
use hsp_link::remote::{self, Event};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::ResponderPub;
use htp_wire::control::{reason, Message};

mod common;
use common::{node, Counter, Node, BULK, MSG_MAX};

fn identity() -> KeyPair {
    KeyPair::from_seed(Seed::new([1; 32]))
}
/// A node that has this device enrolled, and its public keys as the device kept them from pairing.
fn enrolled() -> (Node, ResponderPub) {
    let mut n = node();
    n.enrolled = Some(*identity().pk);
    let keys = n.keys.public();
    (n, keys)
}

/// Everything that happens at `now`: datagrams both ways until none is left. The answer, if one came whole.
fn settle(node: &mut Node, device: &mut Device, now: i64, entropy: &mut dyn EntropySource, request: &[u8], answer: &mut [u8]) -> Result<Option<(usize, usize)>, Error> {
    let mut out = [0u8; OUT_MAX];
    let mut whole = None;
    loop {
        let mut up = vec![];
        while let Some(n) = device.send(now, entropy, request, &mut out)? {
            up.push(out[..n].to_vec());
        }
        if up.is_empty() {
            return Ok(whole);
        }
        for d in up {
            for mut back in node.datagram(now, &d) {
                let r = match device.receive(now, &mut back, answer, &mut out) {
                    Ok(r) => r,
                    Err(e @ Error::Connect(_)) => return Err(e),
                    Err(_) => continue,
                };
                if let Event::Answer { message, total } = r.event {
                    whole = Some((message, total));
                }
                if r.reply_len > 0 {
                    node.datagram(now, &out[..r.reply_len].to_vec());
                }
            }
        }
    }
}

/// One small command (the volume's status) and its answer.
fn command(node: &mut Node, device: &mut Device, now: i64, entropy: &mut dyn EntropySource) -> Result<bool, Error> {
    let mut msg = [0u8; 256];
    let (n, request) = Client::new(1).storage_status(&mut msg).unwrap();
    device.begin(n, n)?;
    let mut answer = vec![0u8; MSG_MAX + BULK];
    let Some((message, _)) = settle(node, device, now, entropy, &msg[..n], &mut answer)? else { return Ok(false) };
    Ok(hsp_client::status(&answer[..message], request).is_ok())
}

#[test]
fn the_device_opens_renews_and_moves_between_commands_by_itself() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer) = (Counter(3), vec![0u8; MSG_MAX + BULK]);
    assert!(!device.connected(0) && device.deadline(0) == 0);
    assert_eq!(device.begin(1, 1), Err(Error::NotConnected));

    // The first call opens the session. Nothing was asked of the shell but to carry datagrams.
    assert_eq!(settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(0) && (device.sessions(), node.sessions.len()) == (1, 1));
    assert_eq!(command(&mut node, &mut device, 10, &mut rng), Ok(true));
    let first = device.session().unwrap().session().indices();

    // Idle for 23 hours (keepalives): the deadline never passes the renewal, and nothing renews before it.
    let renew_at = device.session().unwrap().session().renew_at();
    let mut now = 10;
    while device.deadline(now) < renew_at {
        now = device.deadline(now);
        settle(&mut node, &mut device, now, &mut rng, &[], &mut answer).unwrap();
    }
    assert_eq!((device.deadline(now), device.sessions()), (renew_at, 1));

    // A command begins just as the next session is due. The handshake is made beside it; the command ends on
    // the session it began on, and the device then moves.
    let mut msg = [0u8; 256];
    let (n, request) = Client::new(1).storage_status(&mut msg).unwrap();
    device.begin(n, n).unwrap();
    let (message, _) = settle(&mut node, &mut device, renew_at, &mut rng, &msg[..n], &mut answer).unwrap().expect("the answer");
    assert!(hsp_client::status(&answer[..message], request).is_ok());
    assert_eq!((device.sessions(), node.sessions.len(), node.sessions[0].commands, node.sessions[1].commands), (2, 2, 2, 0));
    // The old session stays open at the node until the new one has answered a command: an idle device says
    // nothing yet.
    assert_eq!(settle(&mut node, &mut device, renew_at + 5, &mut rng, &[], &mut answer), Ok(None));
    assert!(node.closes == 0 && !node.sessions[0].closed);
    assert_eq!(command(&mut node, &mut device, renew_at + 10, &mut rng), Ok(true));
    assert_eq!((node.sessions[0].commands, node.sessions[1].commands), (2, 1));
    // Now it is told, once, inside the old session, and nothing was answered to it.
    assert_eq!(settle(&mut node, &mut device, renew_at + 10, &mut rng, &[], &mut answer), Ok(None));
    assert!(node.closes == 1 && node.sessions[0].closed && !node.sessions[1].closed);
    assert_eq!(command(&mut node, &mut device, renew_at + 15, &mut rng), Ok(true));
    assert_eq!(node.closes, 1);
    let second = device.session().unwrap().session().indices();
    assert!(second.0 != first.0 && second.1 != first.1 && node.dropped == 0);

    // The old session's records are no longer this device's.
    let mut old = vec![4, 0, 0, 0];
    old.extend(first.0.to_le_bytes());
    old.extend([0u8; 40]);
    let mut out = [0u8; OUT_MAX];
    assert_eq!(device.receive(renew_at + 20, &mut old, &mut answer, &mut out).err(), Some(Error::NotOurs));
    assert_eq!(device.receive(renew_at + 20, &mut [9, 9, 9], &mut answer, &mut out).err(), Some(Error::NotOurs));
    assert_eq!(device.receive(renew_at + 20, &mut [], &mut answer, &mut out[..OUT_MAX - 1]).err(), Some(Error::Space));
}

#[test]
fn a_silent_node_is_asked_five_times_then_left_alone_for_a_while() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer) = (Counter(3), vec![0u8; MSG_MAX + BULK]);
    node.deaf = true;
    // Sendings at 0, 1, 3, 7 and 15 s; given up at 31 s.
    let (mut now, mut sendings, mut out) = (0, vec![], [0u8; OUT_MAX]);
    let end = loop {
        let mut sent = 0;
        let r = loop {
            match device.send(now, &mut rng, &[], &mut out) {
                Ok(Some(_)) => sent += 1,
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        if sent > 0 {
            sendings.push((now, sent));
        }
        if let Err(e) = r {
            break e;
        }
        now = device.deadline(now);
    };
    assert_eq!((end, now), (Error::NodeSilent, 31_000));
    assert_eq!(sendings, [(0, 3), (1_000, 3), (3_000, 3), (7_000, 3), (15_000, 3)]);
    assert_eq!(sendings.len(), usize::from(HELLO_TRIES));
    // Quiet: nothing is sent, and the deadline says when the next handshake begins.
    assert_eq!((device.send(now + 1, &mut rng, &[], &mut out), device.deadline(now + 1)), (Ok(None), now + QUIET_MS));
    // The node is back: the next handshake opens the session.
    node.deaf = false;
    now += QUIET_MS;
    assert_eq!(settle(&mut node, &mut device, now, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(now) && device.sessions() == 1);
    assert_eq!(command(&mut node, &mut device, now, &mut rng), Ok(true));
}

#[test]
fn a_busy_nodes_cookie_and_a_spoiled_answer() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer) = (Counter(3), vec![0u8; MSG_MAX + BULK]);

    // An answer changed on the path: no session, an error once, and no weaker way in.
    node.spoil = true;
    assert!(matches!(settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer), Err(Error::Connect(connect::Error::Handshake(_)))));
    assert!(!device.connected(0) && device.sessions() == 0);
    assert_eq!(settle(&mut node, &mut device, QUIET_MS - 1, &mut rng, &[], &mut answer), Ok(None));
    assert!(!device.connected(QUIET_MS - 1));

    // The node under load: it wants a cookie first. The device answers at once, within the same second, and
    // the node reads only datagrams that carry it: 3 without, 3 with.
    node.cookie = Some([0xc7; 16]);
    let before = node.hellos;
    assert_eq!(settle(&mut node, &mut device, QUIET_MS, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(QUIET_MS) && device.sessions() == 1);
    assert_eq!(node.hellos - before, 6);
    assert_eq!(command(&mut node, &mut device, QUIET_MS + 5, &mut rng), Ok(true));
}

#[test]
fn a_session_that_ends_with_no_next_one_ends_the_command_once() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer) = (Counter(3), vec![0u8; MSG_MAX + BULK]);
    settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer).unwrap();
    let end = connect::SESSION_MS;
    // The node goes deaf before the renewal; the device's handshakes go unanswered.
    node.deaf = true;
    let mut msg = [0u8; 256];
    let (n, _) = Client::new(1).storage_status(&mut msg).unwrap();
    assert!(device.connected(end - 1) && !device.connected(end));
    // A command on the ended session: refused once with "handshake again", and the device is free again.
    device.begin(n, n).unwrap();
    let mut out = [0u8; OUT_MAX];
    let mut errors = vec![];
    for _ in 0..8 {
        match device.send(end, &mut rng, &msg[..n], &mut out) {
            Ok(Some(d)) => assert_eq!(out[..d][0], 1, "only handshake datagrams leave"),
            Ok(None) => break,
            Err(e) => errors.push(e),
        }
    }
    assert_eq!(errors, [Error::Session(remote::Error::Record(htp_wire::Error::Exhausted))]);
    assert!(!device.busy());
    // No randomness: no handshake, said plainly, and nothing sent.
    struct Dry;
    impl EntropySource for Dry {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), EntropyError> {
            Err(EntropyError::Unavailable)
        }
        fn health_check(&mut self) -> Result<(), EntropyError> {
            Err(EntropyError::Unavailable)
        }
    }
    let mut fresh = Device::new(&id, &keys);
    assert_eq!(fresh.send(0, &mut Dry, &[], &mut out), Err(Error::Connect(connect::Error::Entropy(EntropyError::Unavailable))));
    assert_eq!(fresh.send(1, &mut Dry, &[], &mut out), Ok(None));
    println!("Device is {} bytes", std::mem::size_of::<Device>());
}

#[test]
fn a_close_from_the_node_ends_the_session_and_an_old_one_past_its_end_is_not_closed() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer, mut out) = (Counter(3), vec![0u8; MSG_MAX + BULK], [0u8; OUT_MAX]);
    settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer).unwrap();
    assert_eq!(command(&mut node, &mut device, 10, &mut rng), Ok(true));

    // The node ends the session (its 24-hour limit) while a command is under way. The device hands the message to
    // the shell, the session and its command are over, and the next call begins a handshake.
    let mut msg = [0u8; 256];
    let (n, _) = Client::new(1).storage_status(&mut msg).unwrap();
    device.begin(n, n).unwrap();
    let mut close = node.close(20, 0, reason::REHANDSHAKE);
    // A copy with one bit changed is no close: the session stays.
    let mut forged = close.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert!(matches!(device.receive(20, &mut forged, &mut answer, &mut out), Err(Error::Session(_))));
    assert!(device.connected(20) && device.busy());
    let r = device.receive(20, &mut close, &mut answer, &mut out).unwrap();
    let Event::Control(c) = r.event else { panic!("the shell is told") };
    assert_eq!(Message::decode(c), Ok(Message::Close(reason::REHANDSHAKE)));
    assert!(!device.connected(20) && !device.busy() && device.session().is_none());
    assert_eq!(device.begin(n, n), Err(Error::NotConnected));
    assert_eq!(settle(&mut node, &mut device, 20, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(20) && (device.sessions(), node.sessions.len(), node.closes) == (2, 2, 0));
    assert_eq!(command(&mut node, &mut device, 30, &mut rng), Ok(true));

    // Renewal with no command after it: the old session reaches its end unproven and is dropped with no
    // message, since it can seal none.
    let renew_at = device.session().unwrap().session().renew_at();
    let mut now = 30;
    while device.deadline(now) < renew_at {
        now = device.deadline(now);
        settle(&mut node, &mut device, now, &mut rng, &[], &mut answer).unwrap();
    }
    settle(&mut node, &mut device, renew_at, &mut rng, &[], &mut answer).unwrap();
    assert_eq!((device.sessions(), node.sessions.len()), (3, 3));
    let end = renew_at + connect::SESSION_MS - connect::RENEW_MS;
    let mut now = renew_at;
    while now < end {
        now = device.deadline(now).min(end);
        settle(&mut node, &mut device, now, &mut rng, &[], &mut answer).unwrap();
    }
    assert_eq!(command(&mut node, &mut device, end + 10, &mut rng), Ok(true));
    assert_eq!(settle(&mut node, &mut device, end + 10, &mut rng, &[], &mut answer), Ok(None));
    assert!(node.closes == 0 && node.sessions[2].commands == 1);
}

#[test]
fn a_revoked_device_stops_for_good_and_a_restarting_node_is_given_time() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer, mut out) = (Counter(3), vec![0u8; MSG_MAX + BULK], [0u8; OUT_MAX]);
    settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer).unwrap();
    assert_eq!(command(&mut node, &mut device, 10, &mut rng), Ok(true));

    // The node restarts: the session is over, and the next handshake waits for the node to be back.
    let mut close = node.close(20, 0, reason::SHUTDOWN);
    device.receive(20, &mut close, &mut answer, &mut out).unwrap();
    assert!(!device.connected(20) && !device.revoked());
    assert_eq!((device.send(20, &mut rng, &[], &mut out), device.deadline(20)), (Ok(None), 20 + QUIET_MS));
    let now = 20 + QUIET_MS;
    assert_eq!(settle(&mut node, &mut device, now, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(now) && device.sessions() == 2);

    // Handshake again (the node's 24-hour limit): at once.
    let mut close = node.close(now + 5, 1, reason::REHANDSHAKE);
    device.receive(now + 5, &mut close, &mut answer, &mut out).unwrap();
    assert_eq!(device.deadline(now + 5), now + 5);
    assert_eq!(settle(&mut node, &mut device, now + 5, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(now + 5) && device.sessions() == 3);

    // Revoked, said inside the session while a command is under way and the next session is being opened.
    let mut msg = [0u8; 256];
    let (n, _) = Client::new(1).storage_status(&mut msg).unwrap();
    device.begin(n, n).unwrap();
    let renew_at = device.session().unwrap().session().renew_at();
    assert!(matches!(device.send(renew_at, &mut rng, &msg[..n], &mut out), Ok(Some(_))), "a handshake is under way");
    (node.enrolled, node.hellos) = (Some([0xee; 32]), 0);
    let mut close = node.close(renew_at, 2, reason::REVOKED);
    let r = device.receive(renew_at, &mut close, &mut answer, &mut out).unwrap();
    let Event::Control(c) = r.event else { panic!("the shell is told") };
    assert_eq!(Message::decode(c), Ok(Message::Close(reason::REVOKED)));
    assert!(device.revoked() && !device.connected(renew_at) && !device.busy() && device.session().is_none());
    assert_eq!(device.begin(n, n), Err(Error::Revoked));
    // Nothing leaves the device, now or a day later, and it asks for no timer.
    for at in [renew_at, renew_at + QUIET_MS, renew_at + connect::SESSION_MS] {
        assert_eq!((device.send(at, &mut rng, &[], &mut out), device.deadline(at)), (Ok(None), i64::MAX));
    }
    assert_eq!(node.hellos, 0);

    // The user asks to try once more: handshakes go out, the node answers none, and the device says so.
    device.retry();
    let mut at = renew_at + connect::SESSION_MS;
    let end = loop {
        match settle(&mut node, &mut device, at, &mut rng, &[], &mut answer) {
            Ok(_) => at = device.deadline(at),
            Err(e) => break e,
        }
    };
    assert!(end == Error::NodeSilent && node.hellos == 15 && !device.connected(at) && !device.revoked());
}
