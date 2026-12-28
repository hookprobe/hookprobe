// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The strict CBOR reader every HSP message and every HTP v2 control message passes first, under four sets
//! of limits: the reader and the validator agree, what is read has one encoding, and the limits hold.
//! The rule is `testkit/cbor.rs`, the same one the mutation test of `hsp-wire` holds. Seeds: `48535001`.
#![no_main]
#[path = "../../testkit/cbor.rs"]
mod cbor;

use hsp_wire::{validate, Limits, Reader};
use libfuzzer_sys::{fuzz_mutator, fuzz_target};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| { conductor_fuzz::cbor_mutator::one(data, size, max_size, seed) });

fuzz_target!(|d: &[u8]| {
    // No limit here nests deeper than 8: the writer the rule writes back with holds 8 open containers.
    for limit in [Limits::CONTROL, Limits { size: 4096, depth: 3, items: 64 }, Limits { size: 64, depth: 1, items: 4 }, Limits { size: 1 << 20, depth: 8, items: 1 << 16 }] {
        let valid = validate(d, &limit).is_ok();
        let read = cbor::shape(d, &limit);
        assert_eq!(valid, read.is_some(), "the validator and the reader disagree under {limit:?}");
        let Some((items, deepest, again)) = read else { continue };
        assert_eq!(again, d, "read from bytes it is not written as");
        assert!(d.len() <= limit.size && items <= limit.items && deepest <= limit.depth, "{items} items, depth {deepest}, {} bytes under {limit:?}", d.len());
        let mut r = Reader::new(d, &limit).unwrap();
        assert!(r.skip().is_some() && r.next_item().is_none() && r.position() == d.len());
    }
});
