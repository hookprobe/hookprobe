// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Pairing as one flow, device against a node played here: the QR code, the key request and answer, the first
//! handshake with the enrollment request inside msg1, then a second session on the keys the device kept. The
//! node's half uses `htp_wire::pair::Window` and the responder of `htp-noise`, the crate the kernel links.
use core::cell::Cell;
use ed25519_compact::{KeyPair, Seed};
use hsp_link::connect::{Channel, Hello};
use hsp_link::pairing::{Error, Pairing, KEY_DATAGRAM};
use hsp_link::remote::DATAGRAM_MAX;
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{htp_hs, htp_rec, responder_read_msg1, responder_read_msg1_with, responder_write_msg2, HsReasm, NoiseErr, ResponderRandomness, ResponderStatic};
use htp_wire::pair::{self, Endpoint, Enroll, Invite, Suite, Window, CODE_LEN};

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

const DEVICE: u32 = 0x1d0c_0de5;
const NODE: u32 = 0x00c0_ffee;
const CODE: [u8; CODE_LEN] = [0x5a; CODE_LEN];

fn identity(seed: u8) -> KeyPair {
    KeyPair::from_seed(Seed::new([seed; 32]))
}
fn node_static(seed: u8) -> ResponderStatic {
    ResponderStatic::from_seeds(&[seed; 32], &[seed + 1; 32], &[seed + 2; 32])
}
fn public_keys(node: &ResponderStatic) -> pair::NodeKeys {
    let public = node.public();
    let mut keys = pair::NodeKeys { x25519: public.x_pk(), mlkem_ek: [0; pair::MLKEM_EK_LEN] };
    keys.mlkem_ek.copy_from_slice(public.k_ek_bytes());
    keys
}
/// What the node shows as a QR code.
fn qr(node: &ResponderStatic) -> Vec<u8> {
    let mut endpoints = [None; pair::MAX_ADDRS];
    let mut addr = [0u8; 16];
    addr[..4].copy_from_slice(&[192, 168, 1, 1]);
    endpoints[0] = Some(Endpoint { addr, len: 4, port: 51820 });
    let mut out = [0u8; 256];
    let n = Invite { keys_hash: public_keys(node).hash(), code: CODE, endpoints }.encode(&mut out).unwrap();
    out[..n].to_vec()
}
fn datagrams(hello: &Hello) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    assert!(hello.datagrams(|d| {
        v.push(d.to_vec());
        true
    }));
    v
}
fn msg1(hello: &[Vec<u8>]) -> Vec<u8> {
    let mut reasm = HsReasm::new();
    for d in hello {
        let (kind, index, _, fragment) = htp_hs::parse(d).unwrap();
        assert_eq!((kind, index), (htp_hs::INIT, DEVICE));
        reasm.feed(fragment).unwrap();
    }
    reasm.message().to_vec()
}
fn msg2(pending: htp_noise::ResponderPending) -> (Vec<Vec<u8>>, htp_noise::Session) {
    let (msg2, session) = responder_write_msg2(pending, &ResponderRandomness::from_test_seeds([0x71; 32], [0x72; 32]), b"").unwrap();
    let mut out = Vec::new();
    assert!(htp_hs::chunk(htp_hs::RESPONSE, DEVICE, Some(NODE), msg2.as_slice(), |d| {
        out.push(d.to_vec());
        true
    }));
    (out, session)
}
fn open(hello: &mut Hello, answer: &[Vec<u8>]) -> Channel {
    let mut channel = None;
    for d in answer {
        channel = hello.receive(0, d, &mut []).unwrap();
    }
    channel.unwrap().0
}
/// The node reads one record of the device's on its session.
fn node_hears(session: &htp_noise::Session, channel: Channel) -> bool {
    let mut device = channel.storage();
    let (mut out, mut plain) = ([0u8; DATAGRAM_MAX], [0u8; 8]);
    assert_eq!(device.send(0, &[], &mut out), Ok(None));
    let n = device.send(htp_wire::KEEPALIVE_MS, &[], &mut out).unwrap().unwrap();
    htp_rec::open(&mut session.recv.into_anti_replay(), NODE, &out[..n], &mut plain) == Ok((0, 0))
}

/// The node's side of a first handshake while its window is open: any identity may speak, and it is enrolled
/// only if msg1 carries the code and names the very key that signed the handshake.
fn node_enrolls(node: &ResponderStatic, window: &mut Window, now: i64, hello: &[Vec<u8>]) -> Result<([u8; 32], String, Vec<Vec<u8>>, htp_noise::Session), &'static str> {
    let seen = Cell::new([0u8; 32]);
    let pending = responder_read_msg1_with(
        node,
        |pk| {
            seen.set(*pk);
            window.is_open(now)
        },
        &msg1(hello),
    )
    .map_err(|_| "handshake")?;
    let enroll = Enroll::decode(pending.payload1.as_slice()).map_err(|_| "payload")?;
    if enroll.suite != Suite::Ed25519 || enroll.key != seen.get() {
        return Err("another key");
    }
    window.redeem(now, enroll.code).map_err(|_| "code")?;
    let name = enroll.name.to_string();
    let (answer, session) = msg2(pending);
    Ok((seen.get(), name, answer, session))
}

#[test]
fn a_device_pairs_from_the_qr_code_and_comes_back_on_the_kept_keys() {
    let (dev, node) = (identity(1), node_static(0x20));
    let mut window = Window::open(CODE, 0);
    let pairing = Pairing::scan(&qr(&node)).unwrap();
    let endpoints: Vec<Endpoint> = pairing.endpoints().collect();
    assert_eq!((endpoints.len(), endpoints[0].port, &endpoints[0].addr[..4]), (1, 51820, &[192, 168, 1, 1][..]));

    // The key request is as long as the answer, and the same every time.
    let (mut request, mut again, mut answer) = ([0u8; KEY_DATAGRAM], [1u8; KEY_DATAGRAM], [0u8; KEY_DATAGRAM]);
    assert_eq!(pairing.request(&mut request), Some(KEY_DATAGRAM));
    assert_eq!(pairing.request(&mut again), Some(KEY_DATAGRAM));
    assert_eq!(request, again);
    assert_eq!(pairing.request(&mut [0u8; KEY_DATAGRAM - 1]), None);
    assert_eq!(window.answer(1_000, &request, &public_keys(&node), &mut answer), Ok(KEY_DATAGRAM));
    let keys = pairing.keys(&answer).unwrap();

    // The first handshake carries the code, the device's key and its name; the node enrolls that key.
    let mut hello = pairing.hello(&dev, &keys, &mut Counter(3), DEVICE, "Ana's phone").unwrap();
    let first = datagrams(&hello);
    let (enrolled, name, reply, session) = node_enrolls(&node, &mut window, 2_000, &first).unwrap();
    assert_eq!((&enrolled[..], name.as_str()), (dev.pk.as_ref(), "Ana's phone"));
    assert!(node_hears(&session, open(&mut hello, &reply)));
    // The code is spent: the same msg1 again, or another device with the same QR code, enrolls nothing.
    assert_eq!(node_enrolls(&node, &mut window, 3_000, &first).err(), Some("handshake"));
    assert!(!window.is_open(3_000));

    // Later, with no window and no QR code: the kept keys open a session for the enrolled key, and only for it.
    let mut hello = Hello::new(&dev, keys.node(), &mut Counter(9), DEVICE, b"").unwrap();
    let pending = responder_read_msg1(&node, &htp_noise::PublicKey::new(enrolled), &msg1(&datagrams(&hello))).unwrap();
    let (reply, session) = msg2(pending);
    assert!(node_hears(&session, open(&mut hello, &reply)));
    let stranger = identity(7);
    let hello = Hello::new(&stranger, keys.node(), &mut Counter(9), DEVICE, b"").unwrap();
    assert_eq!(responder_read_msg1(&node, &htp_noise::PublicKey::new(enrolled), &msg1(&datagrams(&hello))).err(), Some(NoiseErr::UnenrolledIdentity));
}

#[test]
fn keys_the_qr_code_does_not_name_are_never_used() {
    let (node, attacker) = (node_static(0x20), node_static(0x60));
    let pairing = Pairing::scan(&qr(&node)).unwrap();
    let (mut request, mut answer) = ([0u8; KEY_DATAGRAM], [0u8; KEY_DATAGRAM]);
    pairing.request(&mut request).unwrap();
    // Somebody on the network answers first, with a window and keys of their own.
    Window::open([0; CODE_LEN], 0).answer(0, &request, &public_keys(&attacker), &mut answer).unwrap();
    assert_eq!(pairing.keys(&answer).err(), Some(Error::WrongKeys));
    // The node's answer with one bit changed in either key.
    for at in [8, 8 + 32, KEY_DATAGRAM - 1] {
        Window::open(CODE, 0).answer(0, &request, &public_keys(&node), &mut answer).unwrap();
        answer[at] ^= 1;
        assert_eq!(pairing.keys(&answer).err(), Some(Error::WrongKeys));
    }
    // What is not a key answer at all: the request itself, a short datagram, a transport record.
    assert_eq!(pairing.keys(&request).err(), Some(Error::NotOurs));
    assert_eq!(pairing.keys(&answer[..KEY_DATAGRAM - 1]).err(), Some(Error::NotOurs));
    assert_eq!(pairing.keys(&[4, 0, 0, 0, 1, 0, 0, 0]).err(), Some(Error::NotOurs));
    // The real answer still pairs after all of that.
    Window::open(CODE, 0).answer(0, &request, &public_keys(&node), &mut answer).unwrap();
    assert!(pairing.keys(&answer).is_ok());
    // A QR code that is not an invite.
    assert_eq!(Pairing::scan(b"https://example.com").err(), Some(Error::Invite));
    assert_eq!(Pairing::scan(&[]).err(), Some(Error::Invite));
}

#[test]
fn the_node_enrolls_nothing_on_a_wrong_code_a_closed_window_or_a_bad_name() {
    let (dev, node) = (identity(1), node_static(0x20));
    let (mut request, mut answer) = ([0u8; KEY_DATAGRAM], [0u8; KEY_DATAGRAM]);
    let pairing = Pairing::scan(&qr(&node)).unwrap();
    pairing.request(&mut request).unwrap();
    Window::open(CODE, 0).answer(0, &request, &public_keys(&node), &mut answer).unwrap();
    let keys = pairing.keys(&answer).unwrap();
    // A name the owner could be misled by, or none, or too long: refused before anything is sent.
    for name in ["", "phone\nApproved by the owner", &"x".repeat(65)] {
        assert_eq!(pairing.hello(&dev, &keys, &mut Counter(3), DEVICE, name).err(), Some(Error::Name));
    }
    assert!(pairing.hello(&dev, &keys, &mut Counter(3), DEVICE, &"x".repeat(64)).is_ok());
    let hello = datagrams(&pairing.hello(&dev, &keys, &mut Counter(3), DEVICE, "phone").unwrap());
    // The node's window holds another code (an old QR code was scanned): five tries, then it closes.
    let mut other = Window::open([0x11; CODE_LEN], 0);
    for _ in 0..5 {
        assert_eq!(node_enrolls(&node, &mut other, 1_000, &hello).err(), Some("code"));
    }
    assert_eq!(node_enrolls(&node, &mut other, 1_000, &hello).err(), Some("handshake"));
    // The right code after ten minutes.
    let mut late = Window::open(CODE, 0);
    assert_eq!(node_enrolls(&node, &mut late, pair::WINDOW_MS, &hello).err(), Some("handshake"));
    // No window: the node does not answer a key request either.
    assert_eq!(late.answer(pair::WINDOW_MS, &request, &public_keys(&node), &mut answer), Err(pair::Error::Closed));
}
