// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Byte-level vectors for HSP inside HTP v2 (`docs/storage/hsp-vectors.md`): one command and its answer as the
//! four datagrams that cross the link, for the kernel's storage service and any other end to check against.
//!
//! The bytes were computed outside this code (2026-12-17): a script with ChaCha20-Poly1305 written from RFC
//! 8439 (it passes the RFC's section 2.8.2 vector), the record from the HTP v2 specification section 6 and the
//! frames from the HSP specification 3a. This test shows the code writes and reads exactly those.
use hsp_link::remote::{Event, Remote, DATAGRAM_MAX};
use hsp_link::*;
use htp_wire::{Inner, Session, BODY, OVERHEAD};

/// Device to node: bytes 0x01 to 0x20. Node to device: 0x41 to 0x60.
fn keys() -> ([u8; 32], [u8; 32]) {
    (core::array::from_fn(|i| 1 + i as u8), core::array::from_fn(|i| 0x41 + i as u8))
}
const DEVICE: u32 = 0x0d0c_0b0a;
const NODE: u32 = 0x1d1c_1b1a;

/// (frame, datagram) in the order they cross: the request (message `HELLO`, bulk data `bulk`), the node's
/// acknowledgement, the answer (message `OK`, bulk data `data`), the device's acknowledgement.
const VECTORS: [(&str, &str); 4] = [
    ("01010000000001050048454c4c4f62756c6b", "040000001a1b1c1d0000000000000000608bd61667c2a9389e4b7e15db92e25a8eb0e4c8e7a6ead69ee8c1586e9d573387f378"),
    ("02010000000100000000000000", "040000000a0b0c0d00000000000000002fdd3f6524a9190ad6dbded547a3fe1dcba85ffcb8698b281d677ac8fa1a"),
    ("0301000000000102004f4b64617461", "040000000a0b0c0d0100000000000000d7ee97f8f174d9cd5762a8981b7ba76614fbf92a6f83cb790f81862b38b4d02d"),
    ("04010000000100000000000000", "040000001a1b1c1d010000000000000063d141651384c808347073da5fcf9487de3f6783c0f0e5afdaaf231cea6e"),
];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[test]
fn both_ends_write_exactly_the_vectors_and_read_them() {
    let (up, down) = keys();
    let mut device = Remote::new(Session::new(DEVICE, NODE, up, down, (), 0));
    let mut node: Session<()> = Session::new(NODE, DEVICE, down, up, (), 0);
    let mut server = Server::new();
    let (mut out, mut answer, mut request) = ([0u8; DATAGRAM_MAX], [0u8; 16], [0u8; 16]);
    let from_node = |node: &mut Session<()>, frame: &[u8]| {
        let mut d = vec![0u8; 1 + frame.len() + OVERHEAD];
        d[BODY] = 3;
        d[BODY + 1..BODY + 1 + frame.len()].copy_from_slice(frame);
        let n = node.seal(0, &mut d, 1 + frame.len()).unwrap();
        d[..n].to_vec()
    };

    // 0: the request, one part.
    device.begin(5, 9).unwrap();
    let n = device.send(0, b"HELLObulk", &mut out).unwrap().unwrap();
    assert_eq!(out[..n], hex(VECTORS[0].1)[..], "the request");
    let mut d = hex(VECTORS[0].1);
    let len = node.rx.open(0, &mut d).unwrap();
    let Ok(Inner::Storage(frame)) = Inner::parse(&d[BODY..BODY + len]) else { panic!("not a storage record") };
    assert_eq!(frame, hex(VECTORS[0].0));
    let mut reply = [0u8; ACK];
    let t = server.receive(0, frame, &mut request, &mut reply).unwrap();
    assert_eq!((t.whole, &request[..9]), (Some((5, 9)), &b"HELLObulk"[..]));

    // 1: the node's acknowledgement.
    assert_eq!(reply[..t.reply_len], hex(VECTORS[1].0)[..]);
    assert_eq!(from_node(&mut node, &reply[..t.reply_len]), hex(VECTORS[1].1), "the acknowledgement");
    let mut d = hex(VECTORS[1].1);
    let r = device.receive(0, &mut d, &mut answer, &mut out).unwrap();
    assert_eq!((r.event, r.reply_len), (Event::None, 0));

    // 2: the answer, one part.
    server.answer(2, 6).unwrap();
    let mut part = [0u8; FRAME_MAX];
    let n = server.poll(0, b"OKdata", &mut part).unwrap().unwrap();
    assert_eq!(part[..n], hex(VECTORS[2].0)[..]);
    assert_eq!(from_node(&mut node, &part[..n]), hex(VECTORS[2].1), "the answer");
    let mut d = hex(VECTORS[2].1);
    let r = device.receive(0, &mut d, &mut answer, &mut out).unwrap();
    assert_eq!((r.event, &answer[..6]), (Event::Answer { message: 2, total: 6 }, &b"OKdata"[..]));

    // 3: the device's acknowledgement, written as the reply to the answer.
    assert_eq!(out[..r.reply_len], hex(VECTORS[3].1)[..], "the answer's acknowledgement");
    let mut d = hex(VECTORS[3].1);
    let len = node.rx.open(0, &mut d).unwrap();
    assert_eq!(d[BODY..BODY + len], [&[3u8][..], &hex(VECTORS[3].0)].concat()[..]);
    let Ok(Inner::Storage(frame)) = Inner::parse(&d[BODY..BODY + len]) else { panic!("not a storage record") };
    assert_eq!(server.receive(0, frame, &mut request, &mut reply).unwrap().reply_len, 0);
    assert_eq!(server.poll(0, b"OKdata", &mut part), Ok(None), "the exchange is over at the node");
}

#[test]
fn the_frames_are_what_they_say() {
    assert_eq!(Frame::parse(&hex(VECTORS[0].0)), Ok(Frame::Part { answer: false, exchange: 1, index: 0, count: 1, message: 5, bytes: b"HELLObulk" }));
    assert_eq!(Frame::parse(&hex(VECTORS[1].0)), Ok(Frame::Ack { answer: false, exchange: 1, held: 1 }));
    assert_eq!(Frame::parse(&hex(VECTORS[2].0)), Ok(Frame::Part { answer: true, exchange: 1, index: 0, count: 1, message: 2, bytes: b"OKdata" }));
    assert_eq!(Frame::parse(&hex(VECTORS[3].0)), Ok(Frame::Ack { answer: true, exchange: 1, held: 1 }));
}
