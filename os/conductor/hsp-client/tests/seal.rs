// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The object encryption: what opens, and everything that must not.
#![cfg(feature = "seal")]
use hsp_client::seal::*;
use hsp_client::BLOCK;
use std::collections::HashSet;

const PLACE: Place = Place { namespace: 1, object: 42, generation: 3 };

fn key(seed: u8) -> Key {
    Key::new(core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(seed)))
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 5) as u8).collect()
}

fn sealed(k: &Key, place: &Place, index: u16, d: &[u8]) -> Vec<u8> {
    let mut out = vec![0xaa; sealed_len(d.len())];
    assert_eq!(seal_chunk(k, place, index, d, &mut out), Ok(out.len()));
    out
}

#[test]
fn a_chunk_opens_at_every_length_around_the_block_edges() {
    let k = key(1);
    for len in [0, 1, BLOCK - 21, BLOCK - 20, BLOCK - 19, BLOCK, 2 * BLOCK - 20, 2 * BLOCK - 19, 40 * BLOCK] {
        let d = data(len);
        let mut s = sealed(&k, &PLACE, 9, &d);
        assert_eq!(s.len() % BLOCK, 0);
        assert_eq!(s.len(), (len + 20).div_ceil(BLOCK) * BLOCK, "{len}");
        assert!(len < 64 || !s.windows(64).any(|w| w == &d[..64]), "the data is not in the sealed bytes");
        assert_eq!(open_chunk(&k, &PLACE, 9, &mut s), Ok(&d[..]), "{len}");
    }
    // The largest chunk fills 1,024 blocks; one byte more has no place.
    let d = data(CHUNK_MAX);
    let mut s = sealed(&k, &PLACE, 0, &d);
    assert_eq!(s.len(), 1024 * BLOCK);
    assert!(open_chunk(&k, &PLACE, 0, &mut s) == Ok(&d[..]));
    assert_eq!(seal_chunk(&k, &PLACE, 0, &data(CHUNK_MAX + 1), &mut vec![0; 1025 * BLOCK]), Err(Error::Size));
    assert_eq!(seal_chunk(&k, &PLACE, 0, &data(BLOCK), &mut vec![0; BLOCK]), Err(Error::Size));
}

#[test]
fn a_chunk_does_not_open_anywhere_else_or_changed() {
    let k = key(1);
    let d = data(3 * BLOCK + 100);
    let s = sealed(&k, &PLACE, 9, &d);
    let opens = |k: &Key, p: &Place, i: u16, s: &[u8]| open_chunk(k, p, i, &mut s.to_vec()).is_ok();
    assert!(opens(&k, &PLACE, 9, &s));
    // Another key, index, object, generation, namespace.
    assert!(!opens(&key(2), &PLACE, 9, &s));
    assert!(!opens(&k, &PLACE, 8, &s));
    assert!(!opens(&k, &Place { object: 43, ..PLACE }, 9, &s));
    assert!(!opens(&k, &Place { generation: 4, ..PLACE }, 9, &s));
    assert!(!opens(&k, &Place { namespace: 2, ..PLACE }, 9, &s));
    // One bit changed, at every byte (the length, the data, the padding, the tag).
    for at in 0..s.len() {
        let mut t = s.clone();
        t[at] ^= 0x10;
        assert_eq!(open_chunk(&k, &PLACE, 9, &mut t), Err(Error::Open), "byte {at}");
    }
    // Cut short or made longer by a block; not whole blocks; nothing.
    assert!(!opens(&k, &PLACE, 9, &s[..s.len() - BLOCK]));
    assert!(!opens(&k, &PLACE, 9, &[&s[..], &[0; BLOCK][..]].concat()));
    assert!(!opens(&k, &PLACE, 9, &s[..s.len() - 1]));
    assert!(!opens(&k, &PLACE, 9, &[]));
}

#[test]
fn sealing_is_the_same_every_time_and_the_vector_is_fixed() {
    // No randomness in here: the same inputs give the same bytes, on every build. A change to these bytes is a
    // change of format.
    let s = sealed(&key(1), &PLACE, 9, b"HookProbe");
    assert_eq!(s, sealed(&key(1), &PLACE, 9, b"HookProbe"));
    use sha2::Digest;
    let h: [u8; 32] = sha2::Sha256::digest(&s).into();
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, VECTOR, "the sealed form of the fixed chunk");
}
/// Also computed outside this code (2026-12-13): HKDF and ChaCha20-Poly1305 written from RFC 5869 and RFC 8439 in a
/// scratch script, checked against RFC 8439's own vector, gave the same 4,096 bytes.
const VECTOR: &str = "60e61341fc935b55c516088bef460371b4160379157ff125046eec0f30db364b";

#[test]
fn derived_keys_do_not_repeat_across_places_and_uses() {
    // The first block of the sealed form of an empty chunk depends on the derived key alone: no two places or
    // indices may give the same one. The manifest's key is compared in the same set.
    let k = key(1);
    let mut seen = HashSet::new();
    for namespace in 1..4u8 {
        for object in 0..12u32 {
            for generation in 1..12u64 {
                let place = Place { namespace, object, generation };
                for index in 0..24u16 {
                    assert!(seen.insert(sealed(&k, &place, index, &[])[..32].to_vec()));
                }
                let mut m = [0u8; MANIFEST_OVERHEAD + 30];
                seal_manifest(&Wrap { namespace_key: &key(9), epoch: 1, salt: &[0; 32] }, &k, &place, 0, &[0; 30], &mut m).unwrap();
                assert!(seen.insert(m[HEAD + WRAPPED..][..32].to_vec()));
            }
        }
    }
    assert_eq!(seen.len(), 3 * 12 * 11 * 25);
}

#[test]
fn a_manifest_opens_with_the_namespace_key_and_nothing_else() {
    let (ns, object_key, salt) = (key(50), key(60), [3u8; 32]);
    let plain = b"name: holiday.jpg, 3 chunks";
    let mut stored = vec![0u8; plain.len() + MANIFEST_OVERHEAD];
    assert_eq!(seal_manifest(&Wrap { namespace_key: &ns, epoch: 7, salt: &salt }, &object_key, &PLACE, 3, plain, &mut stored), Ok(stored.len()));
    assert_eq!(epoch_of(&stored), Ok(7));
    assert!(!stored.windows(8).any(|w| w == &plain[..8]));
    {
        let mut s = stored.clone();
        let (k, chunks, m) = open_manifest(&ns, &PLACE, &mut s).unwrap();
        assert_eq!((chunks, m), (3, &plain[..]));
        // The key that came out opens a chunk sealed with the one that went in.
        let mut c = sealed(&object_key, &PLACE, 0, b"x");
        assert_eq!(open_chunk(&k, &PLACE, 0, &mut c), Ok(&b"x"[..]));
    }
    let opens = |ns: &Key, p: &Place, s: &[u8]| open_manifest(ns, p, &mut s.to_vec()).is_ok();
    assert!(!opens(&key(51), &PLACE, &stored));
    assert!(!opens(&ns, &Place { generation: 4, ..PLACE }, &stored));
    assert!(!opens(&ns, &Place { object: 1, ..PLACE }, &stored));
    // One bit changed at every byte: the suite, the format, the epoch, the salt, the key, the tags, the manifest.
    for at in 0..stored.len() {
        let mut t = stored.clone();
        t[at] ^= 1;
        assert!(open_manifest(&ns, &PLACE, &mut t).is_err(), "byte {at}");
    }
    let mut unknown = stored.clone();
    unknown[0] = 2;
    assert_eq!(epoch_of(&unknown), Err(Error::Unknown));
    assert!(!opens(&ns, &PLACE, &stored[..stored.len() - 1]));
    assert!(!opens(&ns, &PLACE, &stored[..MANIFEST_OVERHEAD - 1]));
    // The same generation sealed again with another object key and another salt: another wrapping key, so the
    // wrapped keys share nothing (no key and nonce are used twice).
    let mut again = vec![0u8; stored.len()];
    seal_manifest(&Wrap { namespace_key: &ns, epoch: 7, salt: &[4u8; 32] }, &key(61), &PLACE, 3, plain, &mut again).unwrap();
    let x: Vec<u8> = stored[HEAD + 32..HEAD + 64].iter().zip(&again[HEAD + 32..HEAD + 64]).map(|(a, b)| a ^ b).collect();
    let k: Vec<u8> = (0..32u8).map(|i| (i.wrapping_mul(7).wrapping_add(60)) ^ (i.wrapping_mul(7).wrapping_add(61))).collect();
    assert_ne!(x, k, "the two wrapped keys are not under one keystream");
    // The largest manifest the node takes (1,024 bytes) leaves this much for the caller.
    assert_eq!(1024 - MANIFEST_OVERHEAD, 920);
}
