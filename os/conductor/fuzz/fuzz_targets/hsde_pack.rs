// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! A block of the event store: damaged bytes never panic, and what was unpacked comes back after packing it again.
use hsde_store::pack::{pack, unpack, BLOCK, MAX_PACKED};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let (mut a, mut b, mut bytes) = ([0; BLOCK], [0; BLOCK], [0; MAX_PACKED]);
    let Ok((n, used)) = unpack(data, &mut a) else { return };
    assert!((1..=BLOCK).contains(&n) && used <= data.len());
    let len = pack(&a[..n], &mut bytes).unwrap();
    assert_eq!(unpack(&bytes[..len], &mut b), Ok((n, len)));
    assert_eq!(a[..n], b[..n]);
});
