// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Damaged copies of valid HTP v2 messages through every parser of this crate (`testkit/mutate.rs`).
//!
//! What each target holds to, beyond not panicking:
//! - **One encoding.** What a reader accepts, written again, is the bytes it read.
//! - **Nothing changes on a refusal.** A refused record leaves a receiver and a session table as they were.
//! - **Only the sender's own record opens.** A changed record never opens.
//!
//! Not a coverage-guided fuzzer: see the mutator's own note.
#[path = "../../testkit/mutate.rs"]
mod mutate;

use htp_wire::control::{Addr, Config, Message, Net};
use htp_wire::pair::{accept_keys, key_request, Endpoint, Enroll, Invite, NodeKeys, Suite, Window, CODE_LEN, KEY_DATAGRAM, MAX_ADDRS, X25519_LEN};
use htp_wire::renew::{Day, File, KeyRecord, Message as Renewal, Statement, PART};
use htp_wire::{Header, Inner, Kind, Policy, Receiver, Sender, Session, Table, BODY, OVERHEAD};

fn encoded(f: impl Fn(&mut [u8]) -> usize) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    let n = f(&mut b);
    b.truncate(n);
    b
}

fn configs() -> Vec<Config> {
    let mut full = Config {
        v6: Some(Net { addr: Addr::V6([0xfd, 0, 0x68, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]), prefix: 64 }),
        v4: Some(Net { addr: Addr::V4([10, 250, 0, 2]), prefix: 24 }),
        mtu: 1380,
        full: false,
        ..Config::default()
    };
    full.dns[0] = Some(Addr::V6([0xfd, 0, 0x68, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    full.dns[1] = Some(Addr::V4([10, 250, 0, 1]));
    for (i, r) in full.routes.iter_mut().enumerate() {
        *r = Some(Net { addr: Addr::V4([192, 168, i as u8, 0]), prefix: 24 });
    }
    let only6 = Config { v6: Some(Net { addr: Addr::V6([0xfd; 16]), prefix: 128 }), mtu: 1280, ..Config::default() };
    let only4 = Config { v4: Some(Net { addr: Addr::V4([10, 0, 0, 9]), prefix: 32 }), mtu: 9000, full: true, ..Config::default() };
    vec![full, only6, only4]
}

#[test]
fn control_messages_have_one_encoding_and_never_panic() {
    let mut messages: Vec<Message> = configs().into_iter().map(Message::Config).collect();
    messages.extend([Message::Path, Message::Close(0), Message::Close(3), Message::Close(u64::MAX), Message::Wait(0), Message::Wait(1 << 40)]);
    let corpus: Vec<Vec<u8>> = messages.iter().map(|m| encoded(|b| m.encode(b).unwrap())).collect();
    let (accepted, refused) = mutate::run(0x4854_5001, &corpus, |d| {
        let Ok(m) = Message::decode(d) else { return false };
        let again = encoded(|b| m.encode(b).expect("what was read can be written"));
        assert_eq!(again, d, "{m:?} was read from bytes it is not written as");
        true
    });
    assert!(accepted > 0 && refused > accepted, "{accepted} accepted, {refused} refused");
}

fn node_keys(seed: u8) -> NodeKeys {
    NodeKeys { x25519: [seed; X25519_LEN], mlkem_ek: core::array::from_fn(|i| (i as u8) ^ seed) }
}

fn invites(keys: &NodeKeys) -> Vec<Invite> {
    let v4 = Endpoint { addr: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 4, port: 7654 };
    let v6 = Endpoint { addr: [0xfd; 16], len: 16, port: 65535 };
    let mut out = vec![];
    for n in 1..=MAX_ADDRS {
        let mut endpoints = [None; MAX_ADDRS];
        for (i, e) in endpoints.iter_mut().take(n).enumerate() {
            *e = Some(if i % 2 == 0 { v4 } else { v6 });
        }
        out.push(Invite { keys_hash: keys.hash(), code: [0x5a; CODE_LEN], endpoints });
    }
    out
}

#[test]
fn an_invite_and_an_enrollment_have_one_encoding_and_never_panic() {
    let keys = node_keys(1);
    let corpus: Vec<Vec<u8>> = invites(&keys).iter().map(|i| encoded(|b| i.encode(b).unwrap())).collect();
    let (accepted, refused) = mutate::run(0x4854_5002, &corpus, |d| {
        let Ok(i) = Invite::decode(d) else { return false };
        assert_eq!(encoded(|b| i.encode(b).expect("what was read can be written")), d, "{i:?}");
        true
    });
    assert!(accepted > 0 && refused > accepted, "invite: {accepted} accepted, {refused} refused");

    let (code, p256, ed, long) = ([0x5a; CODE_LEN], [7u8; 33], [8u8; 32], "n".repeat(64));
    let enrolls = [
        Enroll { code: &code, suite: Suite::P256, key: &p256, name: "Andrei's iPhone" },
        Enroll { code: &code, suite: Suite::Ed25519, key: &ed, name: "x" },
        Enroll { code: &code, suite: Suite::P256, key: &p256, name: &long },
        Enroll { code: &code, suite: Suite::Ed25519, key: &ed, name: "Tabletă, bucătărie" },
    ];
    let corpus: Vec<Vec<u8>> = enrolls.iter().map(|e| encoded(|b| e.encode(b).unwrap())).collect();
    let (accepted, refused) = mutate::run(0x4854_5003, &corpus, |d| {
        let Ok(e) = Enroll::decode(d) else { return false };
        assert_eq!(encoded(|b| e.encode(b).expect("what was read can be written")), d, "{e:?}");
        assert!(!e.name.chars().any(char::is_control), "a name with a control character came through");
        true
    });
    assert!(accepted > 0 && refused > accepted, "enroll: {accepted} accepted, {refused} refused");
}

/// The key exchange in the clear, before anything is authenticated: the node answers only a request of the
/// exact size and kind, never with more bytes than it was sent, and the app takes only the keys the invite's
/// hash names.
#[test]
fn the_key_exchange_answers_only_its_own_request_and_accepts_only_the_invites_keys() {
    let keys = node_keys(1);
    let invite = invites(&keys)[0];
    let window = Window::open(invite.code, 0);
    let request = encoded(|b| key_request(b).unwrap());
    let answer = encoded(|b| window.answer(0, &request, &keys, b).unwrap());
    let other = encoded(|b| window.answer(0, &request, &node_keys(2), b).unwrap());

    let corpus = vec![request.clone(), answer.clone()];
    let (accepted, refused) = mutate::run(0x4854_5004, &corpus, |d| {
        let mut out = vec![0u8; KEY_DATAGRAM];
        let Ok(n) = window.answer(0, d, &keys, &mut out) else { return false };
        assert_eq!((n, d.len()), (KEY_DATAGRAM, KEY_DATAGRAM), "an answer to a request of another size");
        assert_eq!(Header::decode(d), Ok(Header { kind: Kind::KeyRequest, index: 0 }));
        assert_eq!(out, answer);
        true
    });
    assert!(accepted > 0 && refused > accepted, "answer: {accepted} accepted, {refused} refused");

    let corpus = vec![answer.clone(), other, request];
    let (accepted, refused) = mutate::run(0x4854_5005, &corpus, |d| match accept_keys(d, &invite) {
        Ok(k) => {
            assert_eq!(d, &answer[..], "keys accepted from a datagram that is not the node's answer");
            assert_eq!(k.hash(), invite.keys_hash);
            true
        }
        Err(_) => false,
    });
    assert!(accepted > 0 && refused > accepted, "accept: {accepted} accepted, {refused} refused");
}

fn sealed(tx: &mut Sender, now: i64, index: u32, inner: &Inner) -> Vec<u8> {
    let mut d = vec![0u8; 2048];
    let n = inner.write(&mut d[BODY..]).unwrap();
    let total = tx.seal(now, index, &mut d, n).unwrap();
    d.truncate(total);
    d
}

fn ipv4(len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p
}

fn ipv6(payload: usize) -> Vec<u8> {
    let mut p = vec![0u8; 40 + payload];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(payload as u16).to_be_bytes());
    p
}

/// What a record carries, as plaintext: what is read is written back the same, and an IP packet that is read
/// has the length its own header states.
#[test]
fn the_contents_of_a_record_have_one_encoding_and_never_panic() {
    let (v4, v4_options, v6) = (ipv4(60), { let mut p = ipv4(64); p[0] = 0x46; p }, ipv6(8));
    let inners = [Inner::Keepalive, Inner::Ip(&v4), Inner::Ip(&v4_options), Inner::Ip(&v6), Inner::Control(&[0xa1, 0x00, 0x02]), Inner::Storage(b"frame"), Inner::Stream(0x10, b"export"), Inner::Stream(0x1f, b"")];
    let corpus: Vec<Vec<u8>> = inners.iter().map(|i| encoded(|b| i.write(b).unwrap())).collect();
    let (accepted, refused) = mutate::run(0x4854_5006, &corpus, |d| {
        let Ok(i) = Inner::parse(d) else { return false };
        assert_eq!(encoded(|b| i.write(b).expect("what was read can be written")), d, "{i:?}");
        if let Inner::Ip(p) = i {
            let stated = if p[0] >> 4 == 4 { usize::from(u16::from_be_bytes([p[2], p[3]])) } else { 40 + usize::from(u16::from_be_bytes([p[4], p[5]])) };
            assert_eq!(stated, p.len(), "an IP packet whose header states another length");
        }
        true
    });
    assert!(accepted > 0 && refused > 0, "{accepted} accepted, {refused} refused");
}

/// What a control plane, a stick or anybody in between can hand a device about renewed lists. Whatever is read holds the
/// rules the device relies on: a real day, a part inside its file.
#[test]
fn renewals_have_one_encoding_and_never_panic() {
    let number = 2_026_122_901;
    let full = Statement { number, day: Day::new(20261230).unwrap(), block: [1; 32], allow: [2; 32], signatures: [Some([3; 64]), Some([4; 64]), Some([5; 64])] };
    let two = Statement { signatures: [None, Some([4; 64]), Some([5; 64])], ..full };
    let corpus: Vec<Vec<u8>> = [full, two].iter().map(|s| encoded(|b| s.encode(b).unwrap())).collect();
    let (accepted, refused) = mutate::run(0x4854_5009, &corpus, |d| {
        let Some(s) = Statement::decode(d) else { return false };
        assert_eq!(encoded(|b| s.encode(b).expect("what was read can be written")), d, "{s:?}");
        assert!(Day::of(s.number).is_some_and(|n| n <= s.day));
        true
    });
    assert!(accepted > 0 && refused > 0, "statement: {accepted} accepted, {refused} refused");

    let corpus = [Some([7; 32]), None].map(|key| KeyRecord { generation: 2, key, signature: [9; 64] }.encode().to_vec());
    let (accepted, refused) = mutate::run(0x4854_500a, &corpus, |d| {
        let Some(r) = KeyRecord::decode(d) else { return false };
        assert_eq!(r.encode(), d, "{r:?}");
        true
    });
    assert!(accepted > 0 && refused > 0, "key record: {accepted} accepted, {refused} refused");

    let list = vec![6u8; PART + 100];
    let messages = [
        Renewal::Ask { file: File::Statement, number: None, from: 0 },
        Renewal::Ask { file: File::Allow, number: Some(number), from: 2048 },
        Renewal::part(File::Block, number, 0, &list).unwrap(),
        Renewal::part(File::Block, number, 1024, &list).unwrap(),
        Renewal::Gone { file: File::BlockSig, number: Some(number) },
    ];
    let corpus: Vec<Vec<u8>> = messages.iter().map(|m| encoded(|b| m.encode(b).unwrap())).collect();
    let (accepted, refused) = mutate::run(0x4854_500b, &corpus, |d| {
        let Some(m) = Renewal::decode(d) else { return false };
        assert_eq!(encoded(|b| m.encode(b).expect("what was read can be written")), d, "{m:?}");
        if let Renewal::Part { file, from, total, bytes, .. } = m {
            assert!(from as usize + bytes.len() <= total as usize && total <= file.most());
        }
        true
    });
    assert!(accepted > 0 && refused > 0, "stream: {accepted} accepted, {refused} refused");
}

const TO_NODE: [u8; 32] = [0x11; 32];
const TO_DEVICE: [u8; 32] = [0x22; 32];

/// Sealed records from the network, to a receiver and to a session table: a changed record never opens, a
/// refusal leaves everything as it was, and after all of it the real sender's next record still opens.
#[test]
fn a_changed_record_never_opens_and_a_refusal_changes_nothing() {
    // The device's records to the node (index 7 is the node's own number for the session), and some of the
    // node's records to the device, which must not open at the node either.
    let mut device = Sender::new(TO_NODE, 0, Policy::DEFAULT);
    let mut node_tx = Sender::new(TO_DEVICE, 0, Policy::DEFAULT);
    let v4 = ipv4(40);
    let originals: Vec<Vec<u8>> = [Inner::Keepalive, Inner::Ip(&v4), Inner::Control(&[0xa1, 0x00, 0x02]), Inner::Storage(b"one frame of a storage exchange"), Inner::Storage(&[0x55; 900])]
        .iter()
        .map(|i| sealed(&mut device, 0, 7, i))
        .collect();
    let mut corpus = originals.clone();
    corpus.push(sealed(&mut node_tx, 0, 9, &Inner::Keepalive));
    corpus.push(sealed(&mut node_tx, 0, 7, &Inner::Storage(b"an answer")));

    // A receiver alone.
    let mut rx = Receiver::new(TO_NODE);
    let mut opened = vec![false; originals.len()];
    let (accepted, refused) = mutate::run(0x4854_5007, &corpus, |d| {
        let epoch = rx.epoch();
        let mut work = d.to_vec();
        match rx.open(0, &mut work) {
            Ok(len) => {
                let which = originals.iter().position(|o| o == d).expect("a record opened that the sender never made");
                assert!(!opened[which], "the same record opened twice");
                opened[which] = true;
                assert_eq!(len + OVERHEAD, d.len());
                true
            }
            Err(_) => {
                assert_eq!(rx.epoch(), epoch, "a refused record moved the key epoch");
                false
            }
        }
    });
    assert!(refused > accepted, "{accepted} accepted, {refused} refused");
    assert!(accepted <= originals.len());
    // The sender goes on: its next record opens, so nothing the network sent wore the window or the keys out.
    let mut next = sealed(&mut device, 1, 7, &Inner::Storage(b"after all that"));
    assert!(rx.open(1, &mut next).is_ok(), "the receiver no longer takes its own sender's records");

    // The same through a session table, with a second session beside it.
    let mut device = Sender::new(TO_NODE, 0, Policy::DEFAULT);
    let originals: Vec<Vec<u8>> = (0..6u8).map(|i| sealed(&mut device, 0, 7, &Inner::Storage(&[i; 20]))).collect();
    let mut corpus = originals.clone();
    corpus.push(sealed(&mut node_tx, 0, 7, &Inner::Keepalive));
    corpus.push(sealed(&mut Sender::new([0x33; 32], 0, Policy::DEFAULT), 0, 8, &Inner::Keepalive));
    let mut slots: Vec<Option<Session<u16>>> = (0..4).map(|_| None).collect();
    let mut table = Table::new(&mut slots);
    let mine = table.insert(Session::new(7, 70, TO_DEVICE, TO_NODE, 1000, 0)).unwrap();
    let beside = table.insert(Session::new(8, 80, [0x44; 32], [0x33; 32], 2000, 0)).unwrap();
    let mut opened = vec![false; originals.len() + 1];
    let (mut from, mut home) = (3000u16, 1000u16);
    let (accepted, refused) = mutate::run(0x4854_5008, &corpus, |d| {
        from = from.wrapping_add(1).max(3000);
        let mut work = d.to_vec();
        match table.receive(0, from, &mut work) {
            Ok(r) => {
                // Session 8's one record is in the corpus as well, and opens once at its own session.
                let which = originals.iter().position(|o| o == d).unwrap_or(originals.len());
                assert!(which < originals.len() || r.slot == beside, "a record opened that no sender made");
                assert!(!opened[which], "the same record opened twice");
                opened[which] = true;
                if r.slot == mine {
                    assert!(r.roamed, "a verified record from a new address moves the session");
                    home = from;
                }
                true
            }
            Err(_) => false,
        }
    });
    assert!(refused > accepted && accepted <= originals.len() + 1, "{accepted} accepted, {refused} refused");
    // Only a verified record moved the session: a record from the address it was last verified at does not roam.
    let mut next = sealed(&mut device, 1, 7, &Inner::Keepalive);
    let r = table.receive(1, home, &mut next).expect("the table no longer takes its own sender's records");
    assert_eq!((r.slot, r.roamed), (mine, false), "a refused record moved the session's address");
}
