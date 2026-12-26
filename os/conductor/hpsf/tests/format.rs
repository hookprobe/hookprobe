// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Format version 2 (ADR 0079 amendment 1, ADR 0081 suite 1): sums are domain-separated, so a data block never
//! passes for metadata with the same sum; the root carries the suite and the allocation map; a version 1 root is
//! not a root.
use hpsf::root::{Identity, Root, SUITE};
use hpsf::sim::Ram;
use hpsf::{sum_in, Block, BlockDev, Fs, FsError, Ptr, Space, BLOCK, DATA, META, ROOT};
use sha2::{Digest, Sha256};

#[test]
fn the_three_domains_give_three_sums_for_the_same_bytes() {
    let b = [7u8; BLOCK];
    let (d, m, r) = (sum_in(DATA, &b), sum_in(META, &b), sum_in(ROOT, &b));
    assert!(d != m && m != r && d != r);
    // A pointer's copies say its domain: stored once is data, twice is metadata.
    assert!(Ptr { a: 20, b: 0, sum: d }.matches(&b));
    assert!(!Ptr { a: 20, b: 0, sum: m }.matches(&b));
    assert!(Ptr { a: 20, b: 21, sum: m }.matches(&b));
    assert!(!Ptr { a: 20, b: 21, sum: d }.matches(&b));
    // Suite 1 is SHA-256 over the domain byte, then the block (RFC 9162's leaf and node prefixes).
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(b);
    assert_eq!(m[..], h.finalize()[..16]);
}

#[test]
fn a_root_keeps_its_map_and_dead_list_and_suite() {
    let id = Identity { volume: [1; 16], primary: [2; 16], mirrors: 9 };
    let p = |a: u64| Ptr { a, b: a + 1, sum: [a as u8; 16] };
    let counts = hpsf::root::Counts { on: true, newest: 7, since: 5, restored_at: 11 };
    let r = Root { generation: 17, tree: p(30), blocks: 4096, id, map: p(40), dead: p(50), dead_whole: true, sweep: 3, counts };
    let mut b = [0u8; BLOCK];
    // The numbers of the count ride in the root: six bytes for each namespace from 1.
    let (mut live, mut held) = ([0u64; 256], [0u64; 256]);
    (live[1], live[255], held[1], held[255]) = (3, (1 << 48) - 1, 5, 1 << 40);
    r.encode(&mut b, Some((&live, &held)));
    assert_eq!(Root::decode(&b), Some(r));
    let (mut l, mut h) = ([9u64; 256], [9u64; 256]);
    Root::numbers(&b, &mut l, &mut h);
    assert_eq!((l, h), (live, held));
    // A root that is not counted carries no number, whatever it is given.
    let off = Root { counts: Default::default(), ..r };
    off.encode(&mut b, Some((&live, &held)));
    assert_eq!(Root::decode(&b), Some(off));
    Root::numbers(&b, &mut l, &mut h);
    assert_eq!((l, h), ([0; 256], [0; 256]));
    r.encode(&mut b, Some((&live, &held)));
    assert_eq!(SUITE, 1);
    // One bit changed anywhere before the sum: not a root.
    for at in [0usize, 8, 100, 140, 200] {
        let mut c = b;
        c[at] ^= 1;
        assert_eq!(Root::decode(&c), None, "byte {at}");
    }
}

#[test]
fn a_version_1_volume_is_not_mounted() {
    let mut dev = Ram::new(256);
    Fs::format(&mut dev).unwrap();
    // Rewrite generation 1's root as version 1 wrote it: the old magic, and a plain SHA-256 sum.
    let mut b: Block = [0u8; BLOCK];
    dev.read(1, &mut b).unwrap();
    b[7] = 1;
    let d = Sha256::digest(&b[..BLOCK - 16]);
    b[BLOCK - 16..].copy_from_slice(&d[..16]);
    dev.write(1, &b).unwrap();
    let mut bits = vec![0u64; Space::words(256)];
    let mut node = [0u8; BLOCK];
    assert_eq!(Fs::mount(&mut dev, &mut bits, &mut node).err(), Some(FsError::NoRoot));
}
