// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! An HTP v2 control message from the other end of a session: what is read has one encoding.
//! Seeds: `48545001`.
#![no_main]
use conductor_fuzz::encoded;
use htp_wire::control::Message;
use libfuzzer_sys::{fuzz_mutator, fuzz_target};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| { conductor_fuzz::cbor_mutator::one(data, size, max_size, seed) });

fuzz_target!(|d: &[u8]| {
    let Ok(m) = Message::decode(d) else { return };
    let again = encoded(|b| m.encode(b).expect("what was read can be written"));
    assert_eq!(again, d, "{m:?} was read from bytes it is not written as");
});
