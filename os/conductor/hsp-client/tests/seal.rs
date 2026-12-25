// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The object encryption: what opens, and everything that must not.
#![cfg(feature = "seal")]
use hsp_client::seal::*;
use hsp_client::BLOCK;
use std::collections::HashSet;

const CONTENT: Content = Content { chunks: 3, root: [0x5a; 32] };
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
                seal_manifest(&Wrap { namespace_key: &key(9), epoch: 1, salt: &[0; 32] }, &k, &place, &Content { chunks: 0, root: [0; 32] }, &[0; 30], &mut m).unwrap();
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
    assert_eq!(seal_manifest(&Wrap { namespace_key: &ns, epoch: 7, salt: &salt }, &object_key, &PLACE, &CONTENT, plain, &mut stored), Ok(stored.len()));
    assert_eq!(epoch_of(&stored), Ok(7));
    assert!(!stored.windows(8).any(|w| w == &plain[..8]));
    {
        let mut s = stored.clone();
        let (k, content, m) = open_manifest(&ns, &PLACE, &mut s).unwrap();
        assert_eq!((content, m), (CONTENT, &plain[..]));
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
    seal_manifest(&Wrap { namespace_key: &ns, epoch: 7, salt: &[4u8; 32] }, &key(61), &PLACE, &CONTENT, plain, &mut again).unwrap();
    let x: Vec<u8> = stored[HEAD + 32..HEAD + 64].iter().zip(&again[HEAD + 32..HEAD + 64]).map(|(a, b)| a ^ b).collect();
    let k: Vec<u8> = (0..32u8).map(|i| (i.wrapping_mul(7).wrapping_add(60)) ^ (i.wrapping_mul(7).wrapping_add(61))).collect();
    assert_ne!(x, k, "the two wrapped keys are not under one keystream");
    // The largest manifest the node takes (1,024 bytes) leaves this much for the caller.
    assert_eq!(1024 - MANIFEST_OVERHEAD, 888);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The tree by RFC 9162's own definition, recursively: the split is the largest power of two below the count.
fn by_definition(leaves: &[Vec<u8>]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => Sha256::new_with_prefix([0u8]).chain_update(&leaves[0]).finalize().into(),
        n => {
            let k = (n - 1).next_power_of_two() / 2;
            let k = if k == 0 { 1 } else { k };
            let k = if k * 2 < n { k * 2 } else { k };
            Sha256::new_with_prefix([1u8]).chain_update(by_definition(&leaves[..k])).chain_update(by_definition(&leaves[k..])).finalize().into()
        }
    }
}

#[test]
fn the_tree_is_rfc_9162s() {
    // The Certificate Transparency reference leaves and the roots of their first 1 to 8 (the published vectors).
    let leaves: Vec<Vec<u8>> = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"]
        .iter()
        .map(|h| (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect())
        .collect();
    let roots = [
        "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
        "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
        "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
        "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
        "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
        "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
        "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
        "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
    ];
    let mut t = Tree::new();
    assert_eq!(hex(&t.root()), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    for (leaf, root) in leaves.iter().zip(roots) {
        t.chunk(leaf).unwrap();
        assert_eq!(hex(&t.root()), root);
    }
    // Every count up to 300 against the definition; a chunk fed in pieces is the same chunk.
    let many: Vec<Vec<u8>> = (0..300u32).map(|i| i.to_le_bytes().repeat(i as usize % 7)).collect();
    let mut t = Tree::new();
    for (i, leaf) in many.iter().enumerate() {
        assert_eq!(t.root(), by_definition(&many[..i]), "{i} chunks");
        let (a, b) = leaf.split_at(leaf.len() / 2);
        t.update(a);
        t.update(b);
        t.end_chunk().unwrap();
    }
    // The most chunks an object has, and one more.
    let mut t = Tree::new();
    for _ in 0..65_536 {
        t.chunk(b"x").unwrap();
    }
    assert_eq!(t.chunk(b"x"), Err(Error::Size));
}

#[test]
fn an_object_is_whole_only_when_every_chunk_opened_in_order() {
    let (ns, k) = (key(50), key(60));
    let parts: Vec<Vec<u8>> = (0..5usize).map(|i| data(1000 + i * 3000)).collect();
    let mut tree = Tree::new();
    let sealed_chunks: Vec<Vec<u8>> = parts
        .iter()
        .enumerate()
        .map(|(i, p)| {
            tree.chunk(p).unwrap();
            sealed(&k, &PLACE, i as u16, p)
        })
        .collect();
    let stored_with = |content: &Content| {
        let mut m = vec![0u8; MANIFEST_OVERHEAD + 4];
        seal_manifest(&Wrap { namespace_key: &ns, epoch: 1, salt: &[8; 32] }, &k, &PLACE, content, b"name", &mut m).unwrap();
        m
    };
    let good = Content { chunks: 5, root: tree.root() };
    // `order`: the chunks given, as (index claimed, chunk given). Returns what opened and how it ended.
    let run = |content: &Content, order: &[(u16, usize)]| {
        let mut stored = stored_with(content);
        let (mut o, name) = Opening::new(&ns, &PLACE, &mut stored).unwrap();
        assert_eq!((name, o.chunks()), (&b"name"[..], content.chunks));
        let mut opened = vec![];
        for &(index, which) in order {
            let mut c = sealed_chunks[which].clone();
            match o.chunk(index, &mut c) {
                Ok(d) => {
                    assert_eq!(d, &parts[which][..]);
                    opened.push(index);
                }
                Err(e) => assert_eq!(e, Error::Open),
            }
        }
        (opened, o.finish())
    };
    let all: Vec<(u16, usize)> = (0..5).map(|i| (i, i as usize)).collect();
    assert_eq!(run(&good, &all), (vec![0, 1, 2, 3, 4], Ok(())));
    // The last chunk left out, or the first: not whole.
    assert_eq!(run(&good, &all[..4]), (vec![0, 1, 2, 3], Err(Error::Open)));
    assert_eq!(run(&good, &all[1..]), (vec![], Err(Error::Open)));
    // Two chunks swapped by the node: neither opens in the other's place. Given again rightly, the object is whole.
    assert_eq!(run(&good, &[(0, 0), (1, 2), (1, 1), (2, 1), (2, 2), (3, 3), (4, 4)]), (vec![0, 1, 2, 3, 4], Ok(())));
    // A chunk given twice, one skipped, one past the end.
    assert_eq!(run(&good, &[(0, 0), (0, 0), (2, 2), (1, 1), (5, 4)]).0, vec![0, 1]);
    // A manifest that names fewer chunks, more chunks, or another root: never whole.
    assert_eq!(run(&Content { chunks: 4, ..good }, &all), (vec![0, 1, 2, 3], Err(Error::Open)));
    assert_eq!(run(&Content { chunks: 6, ..good }, &all).1, Err(Error::Open));
    assert_eq!(run(&Content { root: [1; 32], ..good }, &all), (vec![0, 1, 2, 3, 4], Err(Error::Open)));
    // Taken up again: chunks 0 and 1 are held in the clear, the rest opened. A held chunk that is not the
    // object's is seen at the end; a held chunk out of order is refused.
    let resumed = |held: [&[u8]; 2]| {
        let mut stored = stored_with(&good);
        let (mut o, _) = Opening::new(&ns, &PLACE, &mut stored).unwrap();
        assert_eq!(o.held(1, held[1]), Err(Error::Open));
        for (i, h) in held.iter().enumerate() {
            o.held(i as u16, h).unwrap();
        }
        for i in 2..5 {
            o.chunk(i as u16, &mut sealed_chunks[i].clone()).unwrap();
        }
        assert_eq!(o.held(5, held[0]), Err(Error::Open));
        o.finish()
    };
    assert_eq!(resumed([&parts[0], &parts[1]]), Ok(()));
    assert_eq!(resumed([&parts[0], &parts[0]]), Err(Error::Open));
    let mut other = parts[1].clone();
    other[7] ^= 1;
    assert_eq!(resumed([&parts[0], &other]), Err(Error::Open));
    // An object of no chunks is whole at once, with the root of nothing.
    assert_eq!(run(&Content { chunks: 0, root: Tree::new().root() }, &[]), (vec![], Ok(())));
    // The wrong namespace key opens nothing.
    assert!(Opening::new(&key(51), &PLACE, &mut stored_with(&good)).is_err());
}

/// One whole object as it is stored, byte for byte (`docs/storage/hsp-vectors.md`): three chunks (`HookProbe`,
/// an empty one, 5,000 bytes) and the manifest. The object key is `key(1)`, the namespace key `key(2)`, the salt
/// bytes 0xa0 to 0xbf, the epoch 7, the place namespace 1, object 42, generation 3.
///
/// Computed outside this code (2026-12-17): a script with HKDF from RFC 5869 (it passes A.1) and
/// ChaCha20-Poly1305 from RFC 8439 (it passes 2.8.2), the layout from `key-management.md` section 2a, the tree
/// from RFC 9162. A change to any of these bytes is a change of format.
///
/// One thing the script did not find alone: a chunk's 4-byte length is little-endian, while every other number
/// of this format is big-endian, and no document said so. The script first wrote it big-endian and disagreed;
/// it was set to what the code does, and `key-management.md` now states it. So on that one field the script is
/// no second opinion.
#[test]
fn a_whole_object_is_stored_as_the_vectors_say() {
    use sha2::Digest;
    const ROOT: &str = "9d620a95165511d4d328471338d25020e68db7d39d61b5bc64633b5cc767d7cf";
    const CHUNKS: [(usize, &str); 3] = [
        (4096, "864b06dc660ed3c7f31c6694278b8fc367f250a71368ec6018e2b593d069f209"),
        (4096, "ed0fb95dbe893f286ff5764ef3213a78b5ad77eeeba99615af3345d7814c35ec"),
        (8192, "1ee4c2b85121e2cd9cf6ecff5b35b2ec7ca18d663499a903eb2677f018cf28aa"),
    ];
    const MANIFEST: &str = "010100000007a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfb3d3da378582d3bfd6c8eaccc2765d0bc964f69171fbdcd8a86ba402754f6ac1f1ba7a3211785121a941c4ed32fd478e3b883c5816e609d816c739b55a0f402d573ddc80464f692f60a33c273ed91138e5d69e62bd4e43eaa493835d60dfd3b187b30cf0ecbf4d2a00b41a2c49141cf006";
    let plain = [b"HookProbe".to_vec(), vec![], data(5000)];
    let mut tree = Tree::new();
    let mut stored = Vec::new();
    for (i, (p, (len, hash))) in plain.iter().zip(CHUNKS).enumerate() {
        tree.chunk(p).unwrap();
        let s = sealed(&key(1), &PLACE, i as u16, p);
        assert_eq!((s.len(), hex(&sha2::Sha256::digest(&s))), (len, hash.to_string()), "chunk {i}");
        stored.push(s);
    }
    assert_eq!(hex(&tree.root()), ROOT);
    let salt: [u8; 32] = core::array::from_fn(|i| 0xa0 + i as u8);
    let wrap = Wrap { namespace_key: &key(2), epoch: 7, salt: &salt };
    let mut m = vec![0u8; MANIFEST_OVERHEAD + 15];
    let n = seal_manifest(&wrap, &key(1), &PLACE, &Content { chunks: 3, root: tree.root() }, b"name: notes.txt", &mut m).unwrap();
    assert_eq!(hex(&m[..n]), MANIFEST);

    // And read back from the vector's bytes alone.
    let mut m: Vec<u8> = (0..MANIFEST.len()).step_by(2).map(|i| u8::from_str_radix(&MANIFEST[i..i + 2], 16).unwrap()).collect();
    assert_eq!(epoch_of(&m), Ok(7));
    let (mut opening, name) = Opening::new(&key(2), &PLACE, &mut m).unwrap();
    assert_eq!((name, opening.chunks()), (&b"name: notes.txt"[..], 3));
    for (i, (s, p)) in stored.iter_mut().zip(&plain).enumerate() {
        assert_eq!(opening.chunk(i as u16, s), Ok(&p[..]), "chunk {i}");
    }
    assert_eq!(opening.finish(), Ok(()));
}

/// A part of an object: any chunk opens by itself as the chunk it was stored as, and as no other. It does not
/// count towards the object being whole.
#[test]
fn one_chunk_opens_apart_from_the_order_and_only_as_itself() {
    let (ns, k) = (key(51), key(61));
    let parts: Vec<Vec<u8>> = (0..4usize).map(|i| data(2000 + i * 500)).collect();
    let mut tree = Tree::new();
    let sealed_chunks: Vec<Vec<u8>> = parts
        .iter()
        .enumerate()
        .map(|(i, p)| {
            tree.chunk(p).unwrap();
            sealed(&k, &PLACE, i as u16, p)
        })
        .collect();
    let mut stored = vec![0u8; MANIFEST_OVERHEAD + 4];
    seal_manifest(&Wrap { namespace_key: &ns, epoch: 1, salt: &[8; 32] }, &k, &PLACE, &Content { chunks: 4, root: tree.root() }, b"name", &mut stored).unwrap();
    let (mut o, _) = Opening::new(&ns, &PLACE, &mut stored.clone()).unwrap();
    for i in [2usize, 0, 3, 2] {
        assert_eq!(o.part(i as u16, &mut sealed_chunks[i].clone()).unwrap(), &parts[i][..]);
    }
    // Another chunk in its place, a changed byte, an index past the end: none opens.
    assert_eq!(o.part(1, &mut sealed_chunks[2].clone()), Err(Error::Open));
    let mut bad = sealed_chunks[1].clone();
    bad[10] ^= 1;
    assert_eq!(o.part(1, &mut bad), Err(Error::Open));
    assert_eq!(o.part(4, &mut sealed_chunks[3].clone()), Err(Error::Open));
    // The same chunk of another generation of the object does not open here either.
    let later = Place { generation: PLACE.generation + 1, ..PLACE };
    assert_eq!(o.part(0, &mut sealed(&k, &later, 0, &parts[0])), Err(Error::Open));
    // Parts read do not make the object whole: the chunks in order do.
    assert_eq!(Opening::new(&ns, &PLACE, &mut stored.clone()).unwrap().0.finish(), Err(Error::Open));
    for (i, c) in sealed_chunks.iter().enumerate() {
        o.chunk(i as u16, &mut c.clone()).unwrap();
    }
    assert_eq!(o.finish(), Ok(()));
}
