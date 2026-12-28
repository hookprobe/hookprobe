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
use htp_wire::control::{reason, wait, Message};

mod common;
use common::{node, pass, Counter, Lossy, Node, BULK, MSG_MAX};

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

#[test]
fn an_answer_that_lost_one_datagram_does_not_spoil_the_next() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer, mut out) = (Counter(3), vec![0u8; MSG_MAX + BULK], [0u8; OUT_MAX]);
    // One sending of the handshake to the node, and the node's answer.
    let mut sending = |device: &mut Device, node: &mut Node, now: i64| {
        let (mut back, mut out) = (vec![], [0u8; OUT_MAX]);
        while let Some(n) = device.send(now, &mut rng, &[], &mut out).unwrap() {
            back.extend(node.datagram(now, &out[..n]));
        }
        back
    };
    // The answer's last datagram is lost. What came before it is kept as pieces of an answer.
    let mut back = sending(&mut device, &mut node, 0);
    let whole = back.len();
    assert!(whole >= 2, "an answer is more than one datagram");
    for d in &mut back[..whole - 1] {
        device.receive(5, d, &mut answer, &mut out).unwrap();
    }
    assert!(!device.connected(5));
    // The handshake goes out again at 1 s. The node answers with a new message under a new index; it is
    // whole, and it opens the session. (Before 2026-12-20 the old pieces stayed and this answer was dropped.)
    let mut back = sending(&mut device, &mut node, 1_000);
    assert_eq!(back.len(), whole);
    for d in &mut back {
        device.receive(1_005, d, &mut answer, &mut out).unwrap();
    }
    assert!(device.connected(1_005) && device.sessions() == 1);
    assert_eq!(command(&mut node, &mut device, 1_010, &mut Counter(9)), Ok(true));
}

/// One status command over the lossy link, the clock moved by the device's own deadlines. How long it took.
fn lossy_command(node: &mut Node, device: &mut Device, now: &mut i64, entropy: &mut dyn EntropySource, link: &mut Lossy) -> Result<i64, Error> {
    let (mut msg, mut answer, began) = ([0u8; 256], vec![0u8; MSG_MAX + BULK], *now);
    let (n, request) = Client::new(1).storage_status(&mut msg).unwrap();
    device.begin(n, n)?;
    loop {
        if let Some((message, _)) = pass(node, device, *now, entropy, link, &msg[..n], &mut answer)? {
            assert!(hsp_client::status(&answer[..message], request).is_ok());
            return Ok(*now - began);
        }
        *now = device.deadline(*now).min(node.deadline().unwrap_or(i64::MAX)).max(*now + 1);
        assert!(*now - began < 60_000, "a command that neither ends nor fails");
    }
}

/// Twelve different sequences of losses at `lost` in 16; the worst open, command and renewal in ms.
fn over_a_lossy_link(lost: u32) -> (i64, i64, i64) {
    let (mut worst_open, mut worst_command, mut worst_renewal, mut silent, mut closes, mut dropped, mut all) = (0, 0, 0, 0, 0, 0, 0);
    for seed in 1..=12u32 {
        let (id, (mut node, keys)) = (identity(), enrolled());
        let mut device = Device::new(&id, &keys);
        let (mut rng, mut answer) = (Counter(seed as u8), vec![0u8; MSG_MAX + BULK]);
        let mut link = Lossy::new(seed, lost);

        // Open. A handshake is several datagrams each way, and all must arrive in one sending, so it
        // can take several; the device may report a silent node on the way and goes on by itself.
        let mut now = 0i64;
        loop {
            match pass(&mut node, &mut device, now, &mut rng, &mut link, &[], &mut answer) {
                Ok(_) => {}
                Err(Error::NodeSilent) => silent += 1,
                Err(e) => panic!("{e:?}"),
            }
            if device.connected(now) {
                break;
            }
            now = device.deadline(now).max(now + 1);
            assert!(now < 600_000, "no session in ten minutes");
        }
        worst_open = worst_open.max(now);

        // Commands: every one is answered, none is run twice, and the device asks for no second session.
        for _ in 0..40 {
            worst_command = worst_command.max(lossy_command(&mut node, &mut device, &mut now, &mut rng, &mut link).unwrap());
            now += 500;
        }
        let commands = |node: &Node| node.sessions.iter().map(|s| s.commands).sum::<usize>();
        assert_eq!((device.sessions(), commands(&node)), (1, 40));

        // Idle to the renewal on keepalives, then the renewal itself, all on the same link.
        let renew_at = device.session().unwrap().session().renew_at();
        let first = device.session().unwrap().session().indices().0;
        loop {
            match pass(&mut node, &mut device, now, &mut rng, &mut link, &[], &mut answer) {
                Ok(_) => {}
                Err(Error::NodeSilent) => silent += 1,
                Err(e) => panic!("{e:?}"),
            }
            if device.sessions() == 2 {
                break;
            }
            now = device.deadline(now).max(now + 1);
            assert!(now < renew_at + 600_000, "no second session ten minutes after it was due");
        }
        worst_renewal = worst_renewal.max(now - renew_at);
        assert!(device.connected(now) && device.session().unwrap().session().indices().0 != first);

        // Commands on the new session. After the first, the old one is closed: one `CLOSE`, sent once and not
        // again, so on this link it arrives or it does not, and the node's quiet time covers the second case.
        for _ in 0..10 {
            worst_command = worst_command.max(lossy_command(&mut node, &mut device, &mut now, &mut rng, &mut link).unwrap());
            now += 500;
        }
        assert_eq!((device.sessions(), commands(&node)), (2, 50));
        assert!(node.closes <= 1);
        (closes, dropped, all) = (closes + node.closes, dropped + link.dropped, all + link.dropped + link.carried);
    }
    println!("{lost} in 16 lost, 12 runs, {dropped} of {all} datagrams gone: slowest open {worst_open} ms, slowest command {worst_command} ms, slowest renewal {worst_renewal} ms after it was due, node silent reported {silent} times, close arrived in {closes} of 12");
    (worst_open, worst_command, worst_renewal)
}

#[test]
fn a_link_that_loses_datagrams_through_open_commands_renewal_and_close() {
    // Every command is answered and none run twice at every rate (asserted inside). What loss costs is time,
    // and most of it in the handshake: every datagram of it, both ways, must arrive from one sending.
    let (open, command, renewal) = over_a_lossy_link(1);
    assert!(open <= 31_000 && renewal <= 31_000 && command <= 5_000, "one in 16 lost: {open} {command} {renewal}");
    let (open, command, renewal) = over_a_lossy_link(2);
    assert!(open <= 120_000 && renewal <= 120_000 && command <= 10_000, "one in 8 lost: {open} {command} {renewal}");
    // One in four: far beyond a usable link. It still ends, within the ten minutes the loops allow.
    over_a_lossy_link(4);
}

#[test]
fn a_node_that_takes_a_request_and_then_says_nothing_ends_the_command_after_30_seconds() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer, mut out) = (Counter(3), vec![0u8; MSG_MAX + BULK], [0u8; OUT_MAX]);
    settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer).unwrap();

    // The request crosses and is acknowledged; the answer and everything after it is lost (the node lost
    // power). The device has nothing left to send again, so only its own limit can end the command.
    let mut msg = [0u8; 256];
    let (n, _) = Client::new(1).storage_status(&mut msg).unwrap();
    device.begin(n, n).unwrap();
    let sent = device.send(100, &mut rng, &msg[..n], &mut out).unwrap().unwrap();
    let mut back = node.datagram(100, &out[..sent]);
    assert!(back.len() == 2, "an acknowledgement, then the answer");
    device.receive(100, &mut back[0], &mut answer, &mut out).unwrap();
    node.deaf = true;
    let (mut now, mut keepalives) = (100, 0);
    let end = loop {
        match device.send(now, &mut rng, &msg[..n], &mut out) {
            Ok(Some(_)) => keepalives += 1,
            Ok(None) => {
                assert!(device.busy() && device.deadline(now) > now);
                now = device.deadline(now);
            }
            Err(e) => break e,
        }
    };
    assert_eq!((end, now), (Error::Session(remote::Error::Link(hsp_link::Error::Timeout)), 100 + remote::ANSWER_WAIT_MS));
    assert!(keepalives == 1 && !device.busy() && device.connected(now));
    // The session is still there: the same command, sent again when the node is back, is answered.
    node.deaf = false;
    assert_eq!(command(&mut node, &mut device, now + 1_000, &mut rng), Ok(true));

    // A node that is only slow is not cut off: an answer part within the limit starts the wait again.
    device.begin(n, n).unwrap();
    let sent = device.send(now + 2_000, &mut rng, &msg[..n], &mut out).unwrap().unwrap();
    let mut back = node.datagram(now + 2_000, &out[..sent]);
    device.receive(now + 2_000, &mut back[0], &mut answer, &mut out).unwrap();
    assert_eq!(device.send(now + 2_000 + remote::ANSWER_WAIT_MS - 1, &mut rng, &msg[..n], &mut out).map(|d| d.is_some()), Ok(true), "a keepalive, not an error");
    let r = device.receive(now + 2_000 + remote::ANSWER_WAIT_MS - 1, &mut back[1], &mut answer, &mut out).unwrap();
    assert!(matches!(r.event, Event::Answer { .. }) && !device.busy());
}

#[test]
fn a_device_the_owner_has_not_confirmed_waits_and_is_served_once_confirmed() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer, mut out) = (Counter(3), vec![0u8; MSG_MAX + BULK], [0u8; OUT_MAX]);
    node.pending = true;

    // The session opens and the node says at once that it waits for the owner.
    assert_eq!(settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(0) && device.pending() && !device.revoked());

    // A command meanwhile: the node answers its first frame with `WAIT`. The command is over at once, the
    // shell is handed the message, and the session stays.
    let mut msg = [0u8; 256];
    let (n, _) = Client::new(1).storage_status(&mut msg).unwrap();
    device.begin(n, n).unwrap();
    let sent = device.send(2_000, &mut rng, &msg[..n], &mut out).unwrap().unwrap();
    let mut back = node.datagram(2_000, &out[..sent]);
    assert_eq!(back.len(), 1);
    let r = device.receive(2_000, &mut back[0], &mut answer, &mut out).unwrap();
    let Event::Control(c) = r.event else { panic!("the shell is told") };
    assert_eq!(Message::decode(c), Ok(Message::Wait(wait::OWNER)));
    assert!(!device.busy() && device.pending() && device.connected(2_000) && node.sessions[0].commands == 0);
    assert_eq!(device.send(2_000, &mut rng, &[], &mut out), Ok(None), "nothing is sent again by itself");

    // The owner confirms. The shell's next try is answered, and the waiting is over.
    node.pending = false;
    assert_eq!(command(&mut node, &mut device, 4_000, &mut rng), Ok(true));
    assert!(!device.pending() && device.sessions() == 1);

    // The owner declines instead: `CLOSE` with "revoked", and the device stops for good.
    let (mut node, mut device) = (enrolled().0, Device::new(&id, &keys));
    node.pending = true;
    settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer).unwrap();
    assert!(device.pending());
    let mut close = node.close(600_000, 0, reason::REVOKED);
    device.receive(600_000, &mut close, &mut answer, &mut out).unwrap();
    assert!(device.revoked() && !device.pending() && !device.connected(600_000));
}

#[test]
fn a_shell_that_only_follows_the_deadline_still_sends_a_long_command_at_once() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer, mut out) = (Counter(3), vec![0u8; MSG_MAX + BULK], [0u8; OUT_MAX]);
    settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer).unwrap();

    // A request of 48 parts: more than the first window of 16, so its later parts wait for acknowledgements.
    // (The node answers it with an error, which is an answer all the same.)
    let mut request = vec![0u8; 48 * 1_360];
    let (n, _) = Client::new(1).storage_status(&mut request).unwrap();
    device.begin(n, request.len()).unwrap();
    // The simplest loop a shell can write: send what there is, take what comes back, sleep to the deadline.
    // It never calls `send` right after `receive`.
    let (mut now, mut rounds, mut whole) = (1_000i64, 0, false);
    while !whole {
        let mut up = vec![];
        while let Some(len) = device.send(now, &mut rng, &request, &mut out).unwrap() {
            up.push(out[..len].to_vec());
        }
        for d in up {
            for mut back in node.datagram(now, &d) {
                let r = device.receive(now, &mut back, &mut answer, &mut out).unwrap();
                whole |= matches!(r.event, Event::Answer { .. });
                if r.reply_len > 0 {
                    node.datagram(now, &out[..r.reply_len].to_vec());
                }
            }
        }
        rounds += 1;
        assert!(rounds < 100);
        if !whole {
            assert_eq!(device.deadline(now), now, "there is more to send, and the deadline says so");
            now = device.deadline(now);
        }
    }
    // No time passed: before 2026-12-20 the deadline here was the next keepalive, 25 s away, once a window.
    // Two rounds since 2026-12-21: the first window's acknowledgements open the window for all the rest.
    assert!(now == 1_000 && rounds >= 2, "{rounds} rounds, {} ms", now - 1_000);
}

/// The node lost power: it is there again and knows none of its sessions. The first command times out, and the
/// device then opens a session by itself, long before the old one is due for renewal.
#[test]
fn a_node_that_restarted_without_a_word_gets_a_new_session_after_one_command_timed_out() {
    let (id, (mut node, keys)) = (identity(), enrolled());
    let mut device = Device::new(&id, &keys);
    let (mut rng, mut answer, mut out) = (Counter(3), vec![0u8; MSG_MAX + BULK], [0u8; OUT_MAX]);
    settle(&mut node, &mut device, 0, &mut rng, &[], &mut answer).unwrap();
    assert_eq!(command(&mut node, &mut device, 1_000, &mut rng), Ok(true));
    node.start_again();

    let mut msg = [0u8; 256];
    let (n, _) = Client::new(1).storage_status(&mut msg).unwrap();
    device.begin(n, n).unwrap();
    let mut now = 2_000;
    let end = loop {
        match device.send(now, &mut rng, &msg[..n], &mut out) {
            Ok(Some(l)) => assert!(node.datagram(now, &out[..l]).is_empty(), "a session it does not know"),
            Ok(None) => now = device.deadline(now),
            Err(e) => break e,
        }
    };
    assert_eq!(end, Error::Session(remote::Error::Link(hsp_link::Error::Timeout)));
    assert!(now <= 2_000 + remote::ANSWER_WAIT_MS && device.sessions() == 1 && device.deadline(now) <= now);
    // Nothing but the time is needed: the next session opens, and the command is answered in it.
    settle(&mut node, &mut device, now, &mut rng, &[], &mut answer).unwrap();
    assert_eq!((device.sessions(), command(&mut node, &mut device, now + 1, &mut rng)), (2, Ok(true)));

    // A link that was only down: the old session is used until the new one is open, and stays the only one if
    // the node is heard in it first.
    node.deaf = true;
    device.begin(n, n).unwrap();
    let mut now = now + 1_000;
    while !matches!(device.send(now, &mut rng, &msg[..n], &mut out), Err(Error::Session(_))) {
        now = device.deadline(now).max(now + 1);
    }
    assert!(device.connected(now) && !device.busy());
    node.deaf = false;
    assert_eq!(command(&mut node, &mut device, now + 1, &mut rng), Ok(true));
}
