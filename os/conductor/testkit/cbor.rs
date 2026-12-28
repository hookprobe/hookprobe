// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the strict CBOR reader gives for a message, written back: shared by the mutation test of `hsp-wire`
//! and the fuzz target `hsp_cbor`. Included with `#[path]`; nothing ships from it.
#![allow(dead_code)]
use hsp_wire::{Item, Limits, Reader, Writer};

/// The items of `msg` and how deep it nests, counted here from what the reader gives.
pub fn shape(msg: &[u8], limits: &Limits) -> Option<(usize, usize, Vec<u8>)> {
    let mut r = Reader::new(msg, limits).ok()?;
    let mut buf = vec![0u8; msg.len() + 16];
    let mut w = Writer::new(&mut buf);
    // Open containers: how many items each still waits for.
    let (mut open, mut items, mut deepest): (Vec<u64>, usize, usize) = (vec![], 0, 0);
    while let Some(i) = r.next_item() {
        items += 1;
        while open.last() == Some(&0) {
            open.pop();
        }
        if let Some(n) = open.last_mut() {
            *n -= 1;
        }
        match i {
            Item::Uint(v) => w.uint(v),
            Item::Nint(v) => w.nint(v),
            Item::Bytes(b) => w.bytes(b),
            Item::Text(s) => w.text(s),
            Item::Bool(b) => w.bool(b),
            Item::Null => w.null(),
            Item::Array(n) => {
                w.array(n);
                open.push(n);
                deepest = deepest.max(open.len());
            }
            Item::Map(n) => {
                w.map(n);
                open.push(n.checked_mul(2).expect("a map of more pairs than a message can hold was read"));
                deepest = deepest.max(open.len());
            }
        }
        assert!(items <= msg.len(), "more items than bytes");
    }
    assert_eq!(r.position(), msg.len(), "the reader stopped before the end of a message it accepted");
    Some((items, deepest, w.finish().expect("what was read can be written").to_vec()))
}
