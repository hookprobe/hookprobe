// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A device whose identity is a P-256 key in hardware (suite 2): it pairs, opens sessions and renews them, and
//! the hardware is asked for one signature per session. The "hardware" here is a P-256 key in memory that
//! answers as the platforms do: DER, with either `s`.
use core::cell::Cell;
use hsp_client::Client;
use hsp_link::connect::{self, Hello, Identity};
use hsp_link::device::{Device, Error, OUT_MAX, QUIET_MS};
use hsp_link::pairing::{NodeKeys, Pairing, KEY_DATAGRAM};
use hsp_link::remote::Event;
use hsp_link::suite2::{from_der, low_s, P256Signer};
use htp_noise::entropy::EntropySource;
use htp_noise::DeviceId;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

mod common;
use common::{node, Counter, Node, BULK, MSG_MAX};

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Signs,
    /// Locked, or the key is gone.
    Refuses,
    /// Signs with another key than the one it names.
    Wrong,
}

struct Phone {
    key: SigningKey,
    other: SigningKey,
    signs: Cell<u32>,
    mode: Cell<Mode>,
}

fn key(label: u8) -> SigningKey {
    SigningKey::from_bytes(&[label; 32].into()).unwrap()
}

fn phone() -> Phone {
    Phone { key: key(0x31), other: key(0x32), signs: Cell::new(0), mode: Cell::new(Mode::Signs) }
}

/// `r ‖ s` as ASN.1 DER, as Android's Keystore and Apple's Security framework return a signature.
fn der(raw: &[u8; 64]) -> Vec<u8> {
    let int = |v: &[u8]| {
        let v = &v[v.iter().position(|b| *b != 0).unwrap_or(31)..];
        let pad = usize::from(v[0] & 0x80 != 0);
        [&[2, (v.len() + pad) as u8][..], &[0u8][..pad], v].concat()
    };
    let body = [int(&raw[..32]), int(&raw[32..])].concat();
    [&[0x30, body.len() as u8][..], &body].concat()
}

/// The same signature with the other `s`.
fn other_s(s: &Signature) -> Signature {
    Signature::from_scalars(s.r().to_bytes(), (-*s.s()).to_bytes()).unwrap()
}

fn raw(s: &Signature) -> [u8; 64] {
    s.to_bytes().as_slice().try_into().unwrap()
}

impl P256Signer for Phone {
    fn key(&self) -> [u8; 33] {
        self.key.verifying_key().to_sec1_point(true).as_bytes().try_into().unwrap()
    }

    fn sign(&self, h: &[u8; 32]) -> Option<[u8; 64]> {
        self.signs.set(self.signs.get() + 1);
        let s: Signature = match self.mode.get() {
            Mode::Refuses => return None,
            Mode::Wrong => self.other.sign(h),
            Mode::Signs => self.key.sign(h),
        };
        // Hardware does not choose the smaller `s`: every second signature here has the larger one.
        let s = s.normalize_s();
        let s = if self.signs.get() % 2 == 0 { other_s(&s) } else { s };
        from_der(&der(&raw(&s)))
    }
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
                let Ok(r) = device.receive(now, &mut back, answer, &mut out) else { continue };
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

/// The first handshake's datagrams to the node; whether it answered with a session.
fn first(node: &mut Node, hello: &mut Hello, now: i64) -> bool {
    let mut sent = vec![];
    assert!(hello.datagrams(|d| {
        sent.push(d.to_vec());
        true
    }));
    assert!(sent.iter().all(|d| d[0] == 7), "a suite 2 handshake goes out as type 7");
    let mut opened = false;
    for d in sent {
        for back in node.datagram(now, &d) {
            opened |= hello.receive(now, &back, &mut []).unwrap().is_some();
        }
    }
    opened
}

#[test]
fn a_phone_with_a_hardware_key_pairs_opens_renews_and_signs_once_a_session() {
    let (mut node, phone) = (node(), phone());
    let id = DeviceId::p256(&phone.key()).unwrap();

    // Pairing: the enrollment names suite 2 and the 33-byte key, and the handshake proves that key.
    let pairing = Pairing::scan(&node.qr()).unwrap();
    let mut request = [0u8; KEY_DATAGRAM];
    pairing.request(&mut request).unwrap();
    let keys: NodeKeys = pairing.keys(&node.datagram(1_000, &request)[0]).unwrap();
    let mut hello = pairing.hello(Identity::P256(&phone), &keys, &mut Counter(3), 0x1d0c_0de5, "Ana's phone").unwrap();
    assert!(first(&mut node, &mut hello, 2_000));
    assert_eq!((node.enrolled, node.name.as_str(), phone.signs.get()), (Some(id.handle()), "Ana's phone", 1));
    assert!(!node.window.is_open(2_000));

    // From here the device keeps its sessions by itself, on the keys from pairing.
    let mut device = Device::new(Identity::P256(&phone), keys.node());
    let (mut rng, mut answer) = (Counter(9), vec![0u8; MSG_MAX + BULK]);
    assert_eq!(settle(&mut node, &mut device, 3_000, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(3_000) && phone.signs.get() == 2 && node.sessions.len() == 2);
    for i in 0..3 {
        assert_eq!(command(&mut node, &mut device, 3_010 + i, &mut rng), Ok(true));
    }
    assert_eq!(phone.signs.get(), 2, "commands ask nothing of the hardware");

    // 23 hours idle: keepalives only, no signature. Then the renewal: one more, with the larger `s` this time
    // (the device makes it the smaller before it is sent, or the node would not answer).
    let renew_at = device.session().unwrap().session().renew_at();
    let mut now = 3_020;
    while device.deadline(now) < renew_at {
        now = device.deadline(now);
        settle(&mut node, &mut device, now, &mut rng, &[], &mut answer).unwrap();
    }
    assert_eq!((phone.signs.get(), device.sessions()), (2, 1));
    settle(&mut node, &mut device, renew_at, &mut rng, &[], &mut answer).unwrap();
    assert_eq!((phone.signs.get(), device.sessions(), node.sessions.len()), (3, 2, 3));
    assert_eq!(command(&mut node, &mut device, renew_at + 10, &mut rng), Ok(true));
    assert_eq!(node.dropped, 0);
}

#[test]
fn a_key_that_refuses_or_signs_wrongly_sends_nothing_and_another_phone_is_not_let_in() {
    let (mut node, phone) = (node(), phone());
    node.enrolled = Some(DeviceId::p256(&phone.key()).unwrap().handle());
    let keys = node.keys.public();
    let (mut rng, mut out) = (Counter(5), [0u8; OUT_MAX]);

    // The hardware refuses (locked): the device says so once and nothing goes out. It leaves the key alone
    // for 8 seconds, then asks again.
    phone.mode.set(Mode::Refuses);
    let mut device = Device::new(Identity::P256(&phone), &keys);
    assert_eq!(device.send(0, &mut rng, &[], &mut out), Err(Error::Connect(connect::Error::Signer)));
    assert_eq!(device.send(1, &mut rng, &[], &mut out), Ok(None));
    assert_eq!((phone.signs.get(), device.deadline(1)), (1, QUIET_MS));
    assert_eq!(device.send(QUIET_MS, &mut rng, &[], &mut out), Err(Error::Connect(connect::Error::Signer)));
    assert_eq!((phone.signs.get(), node.hellos, device.connected(QUIET_MS)), (2, 0, false));

    // A signature that does not verify under the key named (a wrong key handle, a bad conversion): found on
    // the device, not by a node that stays silent.
    phone.mode.set(Mode::Wrong);
    let now = 2 * QUIET_MS;
    assert_eq!(device.send(now, &mut rng, &[], &mut out), Err(Error::Connect(connect::Error::Signer)));
    assert_eq!((phone.signs.get(), node.hellos), (3, 0));

    // The key signs: the session opens.
    phone.mode.set(Mode::Signs);
    let mut answer = vec![0u8; MSG_MAX + BULK];
    let now = 3 * QUIET_MS;
    assert_eq!(settle(&mut node, &mut device, now, &mut rng, &[], &mut answer), Ok(None));
    assert!(device.connected(now) && node.sessions.len() == 1);
    assert_eq!(command(&mut node, &mut device, now + 10, &mut rng), Ok(true));

    // Another phone, with its own good key, is not this node's device: no answer, no session.
    let stranger = Phone { key: key(0x41), other: key(0x42), signs: Cell::new(0), mode: Cell::new(Mode::Signs) };
    let mut hello = Hello::new(Identity::P256(&stranger), &keys, &mut Counter(7), 0x5151_5151, b"").unwrap();
    assert!(!first(&mut node, &mut hello, now + 20));
    assert_eq!((node.sessions.len(), node.dropped), (1, 1));

    // A key that is not a compressed point is refused before the hardware is asked.
    struct Bad;
    impl P256Signer for Bad {
        fn key(&self) -> [u8; 33] {
            [4; 33]
        }
        fn sign(&self, _: &[u8; 32]) -> Option<[u8; 64]> {
            panic!("not asked")
        }
    }
    assert_eq!(Hello::new(Identity::P256(&Bad), &keys, &mut Counter(7), 1, b"").err(), Some(connect::Error::Signer));
}

#[test]
fn a_signature_from_the_platform_becomes_the_one_form_the_handshake_takes() {
    let k = key(0x55);
    let (mut short_r, mut short_s) = (0, 0);
    for i in 0..2_000u32 {
        let s: Signature = k.sign(&i.to_le_bytes());
        let low = s.normalize_s();
        let high = other_s(&low);
        assert!(low != high && high.normalize_s() == low);
        // Both forms, as DER, give the smaller `s`.
        assert_eq!(from_der(&der(&raw(&low))), Some(raw(&low)));
        assert_eq!(from_der(&der(&raw(&high))), Some(raw(&low)));
        let mut both = raw(&high);
        low_s(&mut both);
        assert_eq!(both, raw(&low));
        low_s(&mut both);
        assert_eq!(both, raw(&low), "the smaller is left alone");
        short_r += u32::from(raw(&low)[0] == 0);
        short_s += u32::from(raw(&low)[32] == 0);
    }
    // Values with a leading zero byte were among them (DER drops it, the fixed form keeps it).
    assert!(short_r > 0 && short_s > 0, "{short_r} {short_s}");

    // What is not exactly a signature is refused.
    let good = der(&raw(&Signature::from_slice(&[0x11; 64]).unwrap()));
    assert!(from_der(&good).is_some());
    let mut cases: Vec<Vec<u8>> = vec![vec![], vec![0x30], good[..good.len() - 1].to_vec(), [&good[..], &[0]].concat()];
    for (at, to) in [(0, 0x31), (2, 0x03), (1, good[1] + 1), (1, good[1] - 1), (3, 0x22)] {
        let mut b = good.clone();
        b[at] = to;
        cases.push(b);
    }
    // A negative integer, a zero, a needless leading zero, 33 bytes without one, a long-form length.
    cases.push(vec![0x30, 6, 2, 1, 0x80, 2, 1, 1]);
    cases.push(vec![0x30, 6, 2, 1, 0, 2, 1, 1]);
    cases.push(vec![0x30, 7, 2, 2, 0, 1, 2, 1, 1]);
    cases.push([&[0x30, 38, 2, 33][..], &[1u8; 33], &[2, 1, 1]].concat());
    cases.push([&[0x30, 0x81, 6, 2, 1, 1, 2, 1, 1][..]].concat());
    for c in cases {
        assert_eq!(from_der(&c), None, "{c:02x?}");
    }
    // An `s` at or above the group's order is left as it is (the handshake refuses it).
    let mut over = [0xffu8; 64];
    low_s(&mut over);
    assert_eq!(over, [0xff; 64]);
}
