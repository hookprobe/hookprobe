// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The index file a device keeps between sessions, from a program that can write the device's files. The
//! file's hash has no key, so the target puts a right hash on every input: what is then read is a sound
//! index (one encoding, objects in order, none twice, none at generation 0) of this node and namespace.
//! Seeds: `48535049`.
#![no_main]
use hsp_client::index::Index;
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

const NODE: [u8; 32] = [7; 32];

fuzz_target!(|d: &[u8]| {
    let mut room = vec![(0u32, 0u64); 64];
    // As it came: read only if its own hash is right.
    if Index::open(d, NODE, 1, &mut room).is_ok() {
        assert!(d.len() >= 32 && Sha256::digest(&d[..d.len() - 32])[..] == d[d.len() - 32..], "read an index whose hash is not right");
    }
    if d.len() < 32 {
        return;
    }
    let mut d = d.to_vec();
    let body = d.len() - 32;
    let h = Sha256::digest(&d[..body]);
    d[body..].copy_from_slice(&h);
    let Ok(index) = Index::open(&d, NODE, 1, &mut room) else { return };
    let mut again = vec![0u8; d.len() + 64];
    let n = index.store(&mut again).unwrap();
    assert_eq!(&again[..n], &d[..], "read from bytes it is not written as");
    let known = index.known();
    assert!(known.windows(2).all(|w| w[0].0 < w[1].0), "objects out of order or twice: {known:?}");
    assert!(known.iter().all(|e| e.1 != 0), "an object at generation 0: {known:?}");
    assert!(d[5] == 1 && d[8..40] == NODE, "another node's or namespace's index was read");
});
