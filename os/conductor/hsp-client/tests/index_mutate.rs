// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Damaged copies of the index file a device keeps between sessions (`testkit/mutate.rs`).
//!
//! The file's hash has no key: it finds a file cut short or damaged, not one written on purpose. So half the
//! copies here are damaged and then given a right hash, as a program that can write the device's files
//! would. Such a file may be read; what must hold then is that the index is a sound one:
//! - **one encoding**: stored again it is the same bytes;
//! - **its objects are in order, none twice, none at generation 0**, so every later check has what it relies on;
//! - **it is this node's and this namespace's**;
//! - and a copy whose hash is not right is refused, whatever else is in it.
//!
//! Not a coverage-guided fuzzer: see the mutator's own note.
#[path = "../../testkit/mutate.rs"]
mod mutate;

use hsp_client::index::{stored_len, Index};
use sha2::{Digest, Sha256};

const NODE: [u8; 32] = [7; 32];

fn stored(objects: &[(u32, u64)], newest: u64, node: [u8; 32], namespace: u8) -> Vec<u8> {
    let mut room = vec![(0u32, 0u64); objects.len()];
    let mut index = Index::new(node, namespace, &mut room);
    index.see(newest).unwrap();
    for (o, g) in objects {
        index.hold(*o, *g).unwrap();
    }
    let mut out = vec![0u8; stored_len(objects.len())];
    let n = index.store(&mut out).unwrap();
    out.truncate(n);
    out
}

#[test]
fn an_index_that_is_read_is_a_sound_one_of_this_node() {
    let corpus = vec![
        stored(&[], 0, NODE, 1),
        stored(&[(1, 1)], 1, NODE, 1),
        stored(&[(1, 3), (2, 9), (7, 4), (100, 12), (u32::MAX, 5)], 12, NODE, 1),
        stored(&(1..=40).map(|i| (i * 3, u64::from(i))).collect::<Vec<_>>(), 77, NODE, 1),
        stored(&[(1, 1)], 1, [8; 32], 1),
        stored(&[(1, 1)], 1, NODE, 2),
    ];
    let mut flip = false;
    let (accepted, refused) = mutate::run(0x4853_5049, &corpus, |d| {
        // Every second copy gets a right hash over whatever it now holds.
        flip = !flip;
        let mut d = d.to_vec();
        let hashed = flip && d.len() >= 32;
        if hashed {
            let body = d.len() - 32;
            let h = Sha256::digest(&d[..body]);
            d[body..].copy_from_slice(&h);
        }
        let mut room = vec![(0u32, 0u64); 64];
        let Ok(index) = Index::open(&d, NODE, 1, &mut room) else { return false };
        let right_hash = d.len() >= 32 && Sha256::digest(&d[..d.len() - 32])[..] == d[d.len() - 32..];
        assert!(right_hash, "read an index whose hash is not right: {d:02x?}");
        let mut again = vec![0u8; d.len() + 64];
        let n = index.store(&mut again).unwrap();
        assert_eq!(&again[..n], &d[..], "read from bytes it is not written as");
        let known = index.known();
        assert!(known.windows(2).all(|w| w[0].0 < w[1].0), "objects out of order or twice: {known:?}");
        assert!(known.iter().all(|e| e.1 != 0), "an object at generation 0: {known:?}");
        assert!(d[5] == 1 && d[8..40] == NODE, "another node's or namespace's index was read");
        true
    });
    assert!(accepted > 0 && refused > 0, "{accepted} accepted, {refused} refused");
}
