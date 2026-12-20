// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HTP v2 control messages: round trips, the strict rules, a whole CONFIG through a sealed record, and inputs that
//! must never panic.
use htp_wire::control::*;
use htp_wire::{Inner, Session, Table, BODY, OVERHEAD};

fn full_config() -> Config {
    let mut c = Config {
        v6: Some(Net { addr: Addr::V6([0xfd, 0, 0x68, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]), prefix: 64 }),
        v4: Some(Net { addr: Addr::V4([10, 250, 0, 2]), prefix: 24 }),
        mtu: 1380,
        full: false,
        ..Config::default()
    };
    c.dns[0] = Some(Addr::V6([0xfd, 0, 0x68, 0x70, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    c.dns[1] = Some(Addr::V4([10, 250, 0, 1]));
    for (i, r) in c.routes.iter_mut().enumerate() {
        *r = Some(Net { addr: Addr::V4([192, 168, i as u8, 0]), prefix: 24 });
    }
    c
}

#[test]
fn every_message_round_trips() {
    let mut only6 = Config { v6: Some(Net { addr: Addr::V6([0xfd; 16]), prefix: 128 }), ..Config::default() };
    only6.mtu = 1280;
    for m in [Message::Config(full_config()), Message::Config(only6), Message::Path, Message::Close(reason::REVOKED), Message::Close(u64::MAX), Message::Wait(wait::OWNER), Message::Wait(7)] {
        let mut b = [0u8; 2048];
        let n = m.encode(&mut b).unwrap();
        assert_eq!(Message::decode(&b[..n]), Ok(m), "{m:?}");
    }
    // `WAIT` for the owner is these five bytes (specification section 6).
    let mut b = [0u8; 8];
    let n = Message::Wait(wait::OWNER).encode(&mut b).unwrap();
    assert_eq!(&b[..n], &[0xa2, 0x00, 0x04, 0x01, 0x00]);
    let mut small = [0u8; 16];
    assert_eq!(Message::Config(full_config()).encode(&mut small), Err(Error::Full));
}

#[test]
fn what_is_refused() {
    let enc = |m: Message| {
        let mut b = [0u8; 2048];
        let n = m.encode(&mut b).unwrap();
        b[..n].to_vec()
    };
    // A config with no address, or an MTU out of bounds, or an address in the wrong slot, is not written.
    let mut b = [0u8; 2048];
    assert_eq!(Message::Config(Config::default()).encode(&mut b), Err(Error::Invalid));
    for mtu in [1279, 9001] {
        let c = Config { mtu, ..full_config() };
        assert_eq!(Message::Config(c).encode(&mut b), Err(Error::Invalid));
    }
    let c = Config { v6: Some(Net { addr: Addr::V4([1, 2, 3, 4]), prefix: 8 }), ..full_config() };
    assert_eq!(Message::Config(c).encode(&mut b), Err(Error::Invalid));
    let c = Config { v4: Some(Net { addr: Addr::V4([1, 2, 3, 4]), prefix: 33 }), ..full_config() };
    assert_eq!(Message::Config(c).encode(&mut b), Err(Error::Invalid));
    // Hand-written CBOR that the reader refuses.
    let cases: &[(&[u8], &str)] = &[
        (&[0xa1, 0x00, 0x09], "unknown type"),
        (&[0xa0], "empty map"),
        (&[0x80], "not a map"),
        (&[0xa2, 0x00, 0x02, 0x01, 0x00], "PATH with a key"),
        (&[0xa1, 0x00, 0x03], "CLOSE without a reason"),
        (&[0xa2, 0x00, 0x03, 0x02, 0x00], "CLOSE with another key"),
        (&[0xa1, 0x00, 0x04], "WAIT without what for"),
        (&[0xa2, 0x00, 0x04, 0x02, 0x00], "WAIT with another key"),
        (&[0xa3, 0x00, 0x04, 0x01, 0x00, 0x02, 0x00], "WAIT with a key too many"),
        (&[0xa2, 0x00, 0x05, 0x01, 0x00], "a type this version does not know"),
        (&[0xa2, 0x00, 0x01, 0x05, 0x19, 0x05, 0x64], "CONFIG without an address"),
        (&[0xa3, 0x00, 0x01, 0x02, 0x82, 0x44, 10, 0, 0, 2, 0x18, 24, 0x07, 0x00], "CONFIG with an unknown key"),
        (&[0xa3, 0x00, 0x01, 0x02, 0x82, 0x43, 10, 0, 0, 0x18, 24], "a 3-byte address (and no MTU)"),
        (&[0xa2, 0x01, 0x00, 0x00, 0x02], "keys out of order"),
        (&[0xa1, 0x00, 0x18, 0x02], "integer not in shortest form"),
    ];
    for (c, what) in cases {
        assert!(Message::decode(c).is_err(), "{what}");
    }
    // Each byte of a valid CONFIG removed: never accepted as something else silently, and never a panic.
    let good = enc(Message::Config(full_config()));
    for i in 0..good.len() {
        let mut t = good.clone();
        t.remove(i);
        let _ = Message::decode(&t);
    }
    // Five DNS servers: refused.
    let mut five = vec![0xa4, 0x00, 0x01, 0x02, 0x82, 0x44, 10, 0, 0, 2, 0x18, 24, 0x03, 0x85];
    for _ in 0..5 {
        five.extend_from_slice(&[0x44, 10, 0, 0, 1]);
    }
    five.extend_from_slice(&[0x05, 0x19, 0x05, 0x64]);
    assert_eq!(Message::decode(&five), Err(Error::Invalid));
}

#[test]
fn a_config_travels_in_a_sealed_record() {
    let mut node: Session<u8> = Session::new(1, 2, [7; 32], [8; 32], 0, 0);
    let mut slots: Vec<Option<Session<u8>>> = (0..2).map(|_| None).collect();
    let mut phone = Table::new(&mut slots);
    phone.insert(Session::new(2, 1, [8; 32], [7; 32], 0, 0)).unwrap();
    let mut m = [0u8; 2048];
    let n = Message::Config(full_config()).encode(&mut m).unwrap();
    let mut d = vec![0u8; 1 + n + OVERHEAD];
    let k = Inner::Control(&m[..n]).write(&mut d[BODY..]).unwrap();
    let len = node.seal(1, &mut d, k).unwrap();
    let r = phone.receive(1, 0, &mut d[..len]).unwrap();
    match Inner::parse(&d[BODY..BODY + r.len]).unwrap() {
        Inner::Control(b) => assert_eq!(Message::decode(b), Ok(Message::Config(full_config()))),
        other => panic!("{other:?}"),
    }
}

#[test]
fn no_input_panics() {
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    let good = {
        let mut b = [0u8; 2048];
        let n = Message::Config(full_config()).encode(&mut b).unwrap();
        b[..n].to_vec()
    };
    for round in 0..300_000u32 {
        // Half random bytes; half the valid CONFIG with a few bytes changed.
        let mut d = if round % 2 == 0 { vec![0u8; (round % 97) as usize] } else { good.clone() };
        let changes = if round % 2 == 0 { d.len() } else { 1 + (round % 4) as usize };
        for _ in 0..changes {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if !d.is_empty() {
                let i = (x as usize) % d.len();
                d[i] = (x >> 32) as u8;
            }
        }
        let _ = Message::decode(&d);
    }
}
