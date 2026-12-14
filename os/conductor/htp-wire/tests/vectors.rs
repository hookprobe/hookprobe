// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Byte-level test vectors for HTP v2 transport records (`docs/design/htp-v2-vectors.md`), asked for by HomePods
//! on #1815 (2026-12-13) to check the kernel's control channel against. Each was also checked against an
//! independent ChaCha20-Poly1305 written from RFC 8439 (which passes the RFC's section 2.8.2 vector), so the
//! nonce, the header as associated data and the rekey are not only self-consistent.
use htp_wire::control::*;
use htp_wire::*;

/// The sending key: bytes 0x01 to 0x20. The receiver index: 0x0d0c0b0a. Epochs move every 3 records.
const KEY: [u8; 32] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32];
const INDEX: u32 = 0x0d0c_0b0a;

/// (plaintext, datagram), in sending order: a keepalive, an IPv4 packet, a CLOSE, then a keepalive in epoch 1.
const VECTORS: [(&str, &str); 4] = [
    ("00", "040000000a0b0c0d00000000000000006391ae819388c4b71703ecac7d2eaef42b"),
    (
        "014500001c00000000401100000afa00020afa00010000000000000000",
        "040000000a0b0c0d0100000000000000619040650f84c908343062da5fc56a5111eb480c00c7429ec0d7b71e7a024a9ae38f7b145249bc608938bf1a4b",
    ),
    ("02a200030103", "040000000a0b0c0d02000000000000006ac4913b3f40a2ab4adcb0cc87d06a16dcf636b4c7dc"),
    ("00", "040000000a0b0c0d0000000001000000c047af5720dea91a8be7e5e4fc35b367a4"),
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn the_sender_writes_exactly_the_vectors_and_the_receiver_reads_them() {
    let pol = Policy { max_records: 3, max_bytes: u64::MAX, max_ms: i64::MAX };
    let mut tx = Sender::new(KEY, 0, pol);
    let mut rx = Receiver::new(KEY);
    for (i, (pt, dg)) in VECTORS.iter().enumerate() {
        let pt = hex(pt);
        let mut d = vec![0u8; pt.len() + OVERHEAD];
        d[BODY..BODY + pt.len()].copy_from_slice(&pt);
        let n = tx.seal(0, INDEX, &mut d, pt.len()).unwrap();
        assert_eq!(d[..n], hex(dg)[..], "vector {i}");
        let mut r = hex(dg);
        assert_eq!(rx.open(0, &mut r), Ok(pt.len()), "vector {i}");
        assert_eq!(r[BODY..BODY + pt.len()], pt[..], "vector {i}");
    }
    assert_eq!(rx.epoch(), 1);
}

#[test]
fn the_plaintexts_are_what_they_say() {
    assert_eq!(Inner::parse(&hex(VECTORS[0].0)), Ok(Inner::Keepalive));
    assert!(matches!(Inner::parse(&hex(VECTORS[1].0)), Ok(Inner::Ip(p)) if p.len() == 28));
    let c = hex(VECTORS[2].0);
    assert_eq!(Inner::parse(&c), Ok(Inner::Control(&c[1..])));
    assert_eq!(Message::decode(&c[1..]), Ok(Message::Close(reason::REHANDSHAKE)));
}
