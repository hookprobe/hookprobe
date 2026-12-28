// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Damaged copies of valid messages through the strict CBOR reader (`testkit/mutate.rs`): every message of
//! HSP and every control message of HTP v2 passes through this reader before anything else looks at it.
//!
//! Beyond not panicking:
//! - **One encoding.** What the reader accepts, written again by the writer, is the bytes it read.
//! - **The reader and the validator agree**, under every limit: a message one of them takes, the other takes.
//! - **Limits hold.** An accepted message is no larger, no deeper and has no more items than the limits say,
//!   and the reader gives exactly the items the message holds: no more, whatever a length inside it claims.
//!
//! Not a coverage-guided fuzzer: see the mutator's own note.
#[path = "../../testkit/mutate.rs"]
mod mutate;

#[path = "../../testkit/cbor.rs"]
mod cbor;

use cbor::shape;
use hsp_wire::{validate, Limits, Reader, Writer};

fn written(f: impl Fn(&mut Writer<'_>)) -> Vec<u8> {
    let mut buf = vec![0u8; 8192];
    let mut w = Writer::new(&mut buf);
    f(&mut w);
    w.finish().unwrap().to_vec()
}

/// Messages shaped like the ones the protocols send: a command with its payload map, lists, nested maps, text
/// keys, every width of integer, strings at the lengths where the head grows, and nesting at the limit.
fn corpus() -> Vec<Vec<u8>> {
    let mut c = vec![
        written(|w| {
            w.map(5);
            for (k, v) in [(0u64, 1u64), (1, 0x20), (2, 7), (3, u64::from(u32::MAX))] {
                w.uint(k);
                w.uint(v);
            }
            w.uint(5);
            w.map(3);
            w.uint(0);
            w.uint(42);
            w.uint(1);
            w.bytes(&[0xab; 32]);
            w.uint(2);
            w.text("holiday.jpg");
        }),
        written(|w| {
            w.map(2);
            w.uint(0);
            w.array(3);
            for i in 0..3u64 {
                w.array(2);
                w.bytes(&[i as u8; 16]);
                w.uint(7654 + i);
            }
            w.uint(1);
            w.map(2);
            w.text("a");
            w.bool(true);
            w.text("bb");
            w.null();
        }),
        written(|w| {
            w.array(9);
            for v in [0u64, 23, 24, 255, 256, 65535, 65536, u64::from(u32::MAX) + 1, u64::MAX] {
                w.uint(v);
            }
        }),
        written(|w| {
            w.array(4);
            for v in [0u64, 23, 24, u64::MAX] {
                w.nint(v);
            }
        }),
        written(|w| {
            w.array(6);
            for n in [0usize, 23, 24, 255, 256, 1000] {
                w.bytes(&vec![0x5a; n]);
            }
        }),
        written(|w| {
            w.array(4);
            for s in ["", "é", "日本語", &"x".repeat(300)] {
                w.text(s);
            }
        }),
        written(|w| {
            w.map(3);
            w.uint(1);
            w.bool(false);
            w.uint(24);
            w.bool(true);
            w.uint(1000);
            w.null();
        }),
        written(|w| w.uint(0)),
        written(|w| w.map(0)),
        written(|w| w.array(0)),
    ];
    // Nesting exactly at the limit of a control message.
    c.push(written(|w| {
        for _ in 0..Limits::CONTROL.depth {
            w.array(1);
        }
        w.uint(1);
    }));
    c
}

#[test]
fn the_reader_has_one_encoding_keeps_its_limits_and_never_panics() {
    let corpus = corpus();
    for m in &corpus {
        assert_eq!(validate(m, &Limits::CONTROL), Ok(()), "{m:02x?}");
    }
    let limits = [Limits::CONTROL, Limits { size: 4096, depth: 3, items: 64 }, Limits { size: 64, depth: 1, items: 4 }, Limits { size: 1 << 20, depth: 8, items: 1 << 16 }];
    // No limit here nests deeper than 8: the writer this test writes back with holds 8 open containers.
    for (n, limit) in limits.iter().enumerate() {
        let (accepted, refused) = mutate::run(0x4853_5001 + n as u64, &corpus, |d| {
            let valid = validate(d, limit).is_ok();
            let read = shape(d, limit);
            assert_eq!(valid, read.is_some(), "the validator and the reader disagree under {limit:?}: {d:02x?}");
            let Some((items, deepest, again)) = read else { return false };
            assert_eq!(again, d, "read from bytes it is not written as");
            assert!(d.len() <= limit.size && items <= limit.items && deepest <= limit.depth, "{items} items, depth {deepest}, {} bytes under {limit:?}", d.len());
            // Skipping the one item is the whole message.
            let mut r = Reader::new(d, limit).unwrap();
            assert!(r.skip().is_some() && r.next_item().is_none() && r.position() == d.len());
            true
        });
        assert!(accepted > 0 && refused > 0, "{limit:?}: {accepted} accepted, {refused} refused");
    }
}
