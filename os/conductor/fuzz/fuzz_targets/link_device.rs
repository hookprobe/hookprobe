// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Frames from a node into a device's call, several in one input (an empty one lets a second pass). The
//! call is for the exchange the first frame names. A whole answer is made of the parts taken for the call and
//! is given once; what goes back is this call's acknowledgement or a part of its request; sending ends.
//! The rule's parts are `testkit/link.rs`, shared with the mutation test. Seeds: `4c4e4b02-seq`.
#![no_main]
#[path = "../../testkit/link.rs"]
mod link;

use conductor_fuzz::sequence;
use hsp_link::{Call, Frame, Path, ACK, FRAME_MAX, PART, PARTS, STREAM_MAX};
use libfuzzer_sys::{fuzz_mutator, fuzz_target};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| { conductor_fuzz::cbor_mutator::several(data, size, max_size, seed) });

fuzz_target!(|data: &[u8]| {
    let frames = sequence(data, 256);
    let exchange = match frames.first().map(|f| Frame::parse(f)) {
        Some(Ok(Frame::Part { exchange, .. } | Frame::Ack { exchange, .. })) => exchange,
        _ => 1,
    };
    // The requests of the seeds' honest exchanges, so their acknowledgements fit; any other exchange gets a
    // size from its number.
    let (message, total) = match exchange {
        1 => (1, 1),
        2 => (40, 40 + 3 * PART),
        3 => (300, PART),
        4 => (20, 2 * PART + 1),
        5 => (64, 9 * PART),
        e => (0, 1 + (e as usize).wrapping_mul(977) % (4 * PART)),
    };
    let request = link::pattern(exchange, total, 1);
    let Ok(mut call) = Call::new(exchange, message, total, Path::new()) else { return };
    let mut answer = vec![0xee_u8; STREAM_MAX];
    let (mut parts, mut reply, mut out) = (link::Parts::default(), [0u8; ACK], [0u8; FRAME_MAX]);
    let (mut now, mut given) = (0i64, false);
    for d in frames {
        now += if d.is_empty() { 1000 } else { 1 };
        if !d.is_empty() {
            if let Ok(t) = call.receive(now, d, &mut answer, &mut reply) {
                if let Ok(Frame::Part { answer: true, index, bytes, .. }) = Frame::parse(d) {
                    parts.note(index, bytes);
                }
                if t.reply_len > 0 {
                    assert_eq!(t.reply_len, ACK);
                    assert!(matches!(Frame::parse(&reply[..ACK]), Ok(Frame::Ack { answer: true, exchange: e, .. }) if e == exchange), "a reply that is not this call's acknowledgement");
                }
                if let Some((message, total)) = t.whole {
                    assert!(!given, "the answer was given twice");
                    given = true;
                    assert!(message <= total && (1..=STREAM_MAX).contains(&total), "{message} of {total}");
                    assert!(parts.made(&answer[..total]), "a whole answer of {total} bytes that is not the parts taken for exchange {exchange}");
                }
            }
        }
        let mut sent = 0;
        while let Ok(Some(n)) = call.poll(now, &request, &mut out) {
            sent += 1;
            assert!(sent <= 4 * PARTS, "poll does not end");
            assert!(matches!(Frame::parse(&out[..n]), Ok(Frame::Part { answer: false, exchange: e, .. }) if e == exchange), "sent something that is not a part of this call's request");
        }
    }
});
