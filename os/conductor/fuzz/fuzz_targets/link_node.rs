// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Frames from a device into the node's end of `hsp-link`, several in one input (an empty one lets a second
//! pass). A whole request is made of the parts taken for its exchange; what goes back is this exchange's
//! acknowledgement or a part of its answer; sending ends; the exchange number never goes down.
//! The rule's parts are `testkit/link.rs`, shared with the mutation test. Seeds: `4c4e4b01-seq`.
#![no_main]
#[path = "../../testkit/link.rs"]
mod link;

use conductor_fuzz::sequence;
use hsp_link::{Frame, Server, ACK, FRAME_MAX, PARTS, STREAM_MAX};
use libfuzzer_sys::{fuzz_mutator, fuzz_target};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| { conductor_fuzz::cbor_mutator::several(data, size, max_size, seed) });

fuzz_target!(|data: &[u8]| {
    let mut server = Server::new();
    let mut request = vec![0xee_u8; STREAM_MAX];
    let answer = link::pattern(0, STREAM_MAX, 3);
    let (mut parts, mut reply, mut out) = (link::Parts::default(), [0u8; ACK], [0u8; FRAME_MAX]);
    let mut now = 0i64;
    for d in sequence(data, 256) {
        now += if d.is_empty() { 1000 } else { 1 };
        let before = server.exchange();
        let taken = if d.is_empty() { None } else { server.receive(now, d, &mut request, &mut reply).ok() };
        assert!(server.exchange() >= before, "the node's exchange number went down");
        if server.exchange() != before {
            parts.clear();
        }
        if let Some(t) = taken {
            if let Ok(Frame::Part { answer: false, index, bytes, .. }) = Frame::parse(d) {
                parts.note(index, bytes);
            }
            if t.reply_len > 0 {
                assert_eq!(t.reply_len, ACK);
                assert!(matches!(Frame::parse(&reply[..ACK]), Ok(Frame::Ack { answer: false, exchange, .. }) if exchange == server.exchange()), "a reply that is not this exchange's acknowledgement");
            }
            if let Some((message, total)) = t.whole {
                assert!(message <= total && (1..=STREAM_MAX).contains(&total), "{message} of {total}");
                assert!(parts.made(&request[..total]), "a whole request of {total} bytes that is not the parts taken for exchange {}", server.exchange());
                parts.clear();
                // Answer it, with a size the device does not choose freely.
                let n = 1 + (total * 7 + d.len()) % STREAM_MAX;
                server.answer((n / 2).min(usize::from(u16::MAX)), n).unwrap();
            }
        }
        let mut sent = 0;
        while let Ok(Some(n)) = server.poll(now, &answer, &mut out) {
            sent += 1;
            assert!(sent <= 4 * PARTS, "poll does not end");
            assert!(n <= FRAME_MAX);
            assert!(matches!(Frame::parse(&out[..n]), Ok(Frame::Part { answer: true, exchange, .. }) if exchange == server.exchange()), "sent something that is not a part of this exchange's answer");
        }
    }
});
