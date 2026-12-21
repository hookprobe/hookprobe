// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HTP v2 pairing: the invite, the key exchange in the clear checked by hash, the window's rules, enrollment.
use htp_wire::pair::*;
use htp_wire::{Header, Kind};

fn keys(seed: u8) -> NodeKeys {
    NodeKeys { x25519: [seed; X25519_LEN], mlkem_ek: core::array::from_fn(|i| (i as u8) ^ seed) }
}

fn invite(k: &NodeKeys) -> Invite {
    let mut e = [None; MAX_ADDRS];
    e[0] = Some(Endpoint { addr: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], len: 4, port: 7654 });
    e[1] = Some(Endpoint { addr: [0xfd; 16], len: 16, port: 7654 });
    Invite { keys_hash: k.hash(), code: [0x5a; CODE_LEN], endpoints: e }
}

#[test]
fn the_whole_pairing_in_order() {
    let node = keys(1);
    let inv = invite(&node);
    // The QR code: small enough for a comfortable QR (well under 200 bytes), and it round-trips.
    let mut qr = [0u8; 256];
    let n = inv.encode(&mut qr).unwrap();
    assert!(n < 120, "{n} bytes");
    let scanned = Invite::decode(&qr[..n]).unwrap();
    assert_eq!(scanned, inv);
    // The node opens a window; the app asks for keys and checks them against the hash.
    let mut w = Window::open(inv.code, 1_000);
    let mut req = [0u8; KEY_DATAGRAM];
    key_request(&mut req).unwrap();
    let mut ans = [0u8; KEY_DATAGRAM];
    assert_eq!(w.answer(1_000, &req, &node, &mut ans), Ok(KEY_DATAGRAM));
    assert_eq!(req.len(), ans.len(), "never answers more than it receives");
    let got = accept_keys(&ans, &scanned).unwrap();
    assert_eq!(got.hash(), node.hash());
    // Enrollment: the code once.
    let key = [7u8; 33];
    let e = Enroll { code: &scanned.code, suite: Suite::P256, key: &key, name: "Andrei's iPhone" };
    let mut b = [0u8; 256];
    let m = e.encode(&mut b).unwrap();
    let d = Enroll::decode(&b[..m]).unwrap();
    assert_eq!(d, e);
    assert_eq!(w.redeem(2_000, d.code), Ok(()));
    assert_eq!(w.redeem(2_001, d.code), Err(Error::Closed), "one use");
    assert_eq!(w.answer(2_001, &req, &node, &mut ans), Err(Error::Closed), "no keys once used");
}

#[test]
fn a_substituted_key_answer_is_refused() {
    let node = keys(1);
    let inv = invite(&node);
    let w = Window::open(inv.code, 0);
    let mut req = [0u8; KEY_DATAGRAM];
    key_request(&mut req).unwrap();
    // An attacker on the network answers with its own keys.
    let mut ans = [0u8; KEY_DATAGRAM];
    w.answer(0, &req, &keys(2), &mut ans).unwrap();
    assert!(matches!(accept_keys(&ans, &inv), Err(Error::WrongKeys)));
    // Any single changed byte of the real answer: refused.
    w.answer(0, &req, &node, &mut ans).unwrap();
    for i in 0..KEY_DATAGRAM {
        let mut t = ans;
        t[i] ^= 0x01;
        assert!(accept_keys(&t, &inv).is_err(), "byte {i}");
    }
    assert!(accept_keys(&ans[..KEY_DATAGRAM - 1], &inv).is_err());
}

#[test]
fn the_window_rules() {
    let node = keys(1);
    let mut req = [0u8; KEY_DATAGRAM];
    key_request(&mut req).unwrap();
    let mut ans = [0u8; KEY_DATAGRAM];
    // Ten minutes, then closed.
    let w = Window::open([1; CODE_LEN], 0);
    assert!(w.is_open(WINDOW_MS - 1));
    assert!(!w.is_open(WINDOW_MS));
    assert_eq!(w.answer(WINDOW_MS, &req, &node, &mut ans), Err(Error::Closed));
    // A short request (amplification) or another type: no answer.
    assert_eq!(w.answer(0, &req[..100], &node, &mut ans), Err(Error::Invalid));
    let mut other = req;
    let mut h = [0u8; 8];
    Header { kind: Kind::Transport, index: 0 }.encode(&mut h);
    other[..8].copy_from_slice(&h);
    assert_eq!(w.answer(0, &other, &node, &mut ans), Err(Error::Invalid));
    // Five wrong codes close it, even for the right code after.
    let mut w = Window::open([1; CODE_LEN], 0);
    for _ in 0..MAX_ATTEMPTS {
        assert_eq!(w.redeem(1, &[2; CODE_LEN]), Err(Error::WrongCode));
    }
    assert_eq!(w.redeem(1, &[1; CODE_LEN]), Err(Error::Closed));
    // A code of the wrong length is a wrong code.
    let mut w = Window::open([1; CODE_LEN], 0);
    assert_eq!(w.redeem(1, &[1; CODE_LEN - 1]), Err(Error::WrongCode));
}

#[test]
fn malformed_invites_and_enrollments_are_refused() {
    let inv = invite(&keys(1));
    let mut b = [0u8; 256];
    // No endpoint, or a 5-byte address: not written.
    let none = Invite { endpoints: [None; MAX_ADDRS], ..inv };
    assert!(none.encode(&mut b).is_err());
    let mut bad = inv;
    bad.endpoints[0] = Some(Endpoint { addr: [0; 16], len: 5, port: 1 });
    assert!(bad.encode(&mut b).is_err());
    // Enrollment: wrong key length for the suite, no name, a long name, a control character, an unknown suite.
    let k32 = [1u8; 32];
    let code = [0u8; CODE_LEN];
    for e in [
        Enroll { code: &code, suite: Suite::P256, key: &k32, name: "x" },
        // The 65-byte form of a P-256 key: one form only, the compressed one.
        Enroll { code: &code, suite: Suite::P256, key: &[4u8; 65], name: "x" },
        Enroll { code: &code, suite: Suite::Ed25519, key: &k32, name: "" },
        Enroll { code: &code, suite: Suite::Ed25519, key: &k32, name: &"n".repeat(NAME_MAX + 1) },
        Enroll { code: &code[..8], suite: Suite::Ed25519, key: &k32, name: "x" },
    ] {
        assert!(e.encode(&mut b).is_err(), "{e:?}");
    }
    let ok = Enroll { code: &code, suite: Suite::Ed25519, key: &k32, name: "laptop\u{7}" };
    // Encoding does not check control characters; decoding refuses them (a name is shown to the owner).
    let n = ok.encode(&mut b).unwrap();
    assert!(Enroll::decode(&b[..n]).is_err());
    let good = Enroll { name: "laptop", ..ok };
    let n = good.encode(&mut b).unwrap();
    let mut t = b[..n].to_vec();
    // Suite 3 written by hand: refused.
    let suite_at = t.windows(2).position(|w| w == [0x01, 0x01]).unwrap();
    t[suite_at + 1] = 0x03;
    assert!(Enroll::decode(&t).is_err());
    // Mutations of a valid invite and enrollment never panic.
    let n = inv.encode(&mut b).unwrap();
    let base = b[..n].to_vec();
    for i in 0..base.len() {
        for v in [0u8, 0xff, 0x18, 0x40] {
            let mut t = base.clone();
            t[i] = v;
            let _ = Invite::decode(&t);
            let _ = Enroll::decode(&t);
        }
    }
}
