// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The index a device keeps of a node between sessions (`hsp_client::index`): its file is read back as it was
//! written, and a file that is cut short, damaged, another node's or out of order is refused whole.
use hsp_client::index::{stored_len, Error, Index};
use hsp_client::Finding;
use std::collections::BTreeMap;

const NODE: [u8; 32] = [7; 32];

fn filled(room: &mut [(u32, u64)]) -> Index<'_> {
    let mut i = Index::new(NODE, 1, room);
    for (object, generation) in [(30, 1), (5, 3), (12, 2), (1, 1)] {
        i.hold(object, generation).unwrap();
    }
    i.see(41).unwrap();
    i
}

#[test]
fn an_index_is_read_back_as_it_was_written() {
    let (mut room, mut again) = ([(0, 0); 8], [(0, 0); 8]);
    let i = filled(&mut room);
    assert_eq!(i.known(), [(1, 1), (5, 3), (12, 2), (30, 1)]);
    let mut file = [0u8; 256];
    let n = i.store(&mut file).unwrap();
    assert_eq!(n, stored_len(4));
    assert_eq!(n, 52 + 4 * 12 + 32);
    let back = Index::open(&file[..n], NODE, 1, &mut again).unwrap();
    assert_eq!((back.known(), back.newest(), back.len()), (i.known(), 41, 4));
    assert_eq!((back.floor(5), back.floor(6)), (3, 0));
    // The same index gives the same bytes, and they begin as the format says.
    let mut second = [0u8; 256];
    assert_eq!(back.store(&mut second).unwrap(), n);
    assert_eq!(file[..n], second[..n]);
    assert_eq!(&file[..8], b"HSPI\x01\x01\0\0");
    // An empty index is a file too.
    let (mut a, mut b) = ([(0, 0); 0], [(0, 0); 0]);
    let n = Index::new(NODE, 1, &mut a).store(&mut file).unwrap();
    assert_eq!(n, 84);
    assert!(Index::open(&file[..n], NODE, 1, &mut b).unwrap().is_empty());
}

#[test]
fn a_file_cut_short_or_changed_anywhere_is_refused_whole() {
    let (mut room, mut again) = ([(0, 0); 8], [(0, 0); 8]);
    let mut file = [0u8; 256];
    let n = filled(&mut room).store(&mut file).unwrap();
    for len in 0..n {
        assert!(Index::open(&file[..len], NODE, 1, &mut again).is_err(), "cut to {len} bytes");
    }
    assert_eq!(Index::open(&file[..n + 1], NODE, 1, &mut again).err(), Some(Error::Damaged), "a byte too many");
    for at in 0..n {
        for bit in 0..8 {
            let mut f = file;
            f[at] ^= 1 << bit;
            let e = Index::open(&f[..n], NODE, 1, &mut again).err();
            assert!(matches!(e, Some(Error::Damaged | Error::Format)), "bit {bit} of byte {at}: {e:?}");
        }
    }
}

#[test]
fn another_nodes_index_and_one_too_large_are_named() {
    let (mut room, mut again) = ([(0, 0); 8], [(0, 0); 8]);
    let mut file = [0u8; 256];
    let n = filled(&mut room).store(&mut file).unwrap();
    assert_eq!(Index::open(&file[..n], [8; 32], 1, &mut again).err(), Some(Error::Other));
    assert_eq!(Index::open(&file[..n], NODE, 2, &mut again).err(), Some(Error::Other));
    assert_eq!(Index::open(&file[..n], NODE, 1, &mut again[..3]).err(), Some(Error::Room { needed: 4 }));
    assert_eq!(filled(&mut room).store(&mut file[..n - 1]).err(), Some(Error::Room { needed: n }));
}

/// A file with a right hash whose entries are out of order, twice the same, or at generation 0: a program
/// wrote it wrongly. `Audit` and the floors rely on the order.
#[test]
fn entries_out_of_order_are_refused_though_the_hash_is_right() {
    use sha2::{Digest, Sha256};
    let file = |entries: &[(u32, u64)]| {
        let mut f = b"HSPI\x01\x01\0\0".to_vec();
        f.extend(NODE);
        f.extend(9u64.to_be_bytes());
        f.extend((entries.len() as u32).to_be_bytes());
        for (o, g) in entries {
            f.extend(o.to_be_bytes());
            f.extend(g.to_be_bytes());
        }
        let h = Sha256::digest(&f);
        f.extend(h);
        f
    };
    let mut room = [(0, 0); 8];
    assert_eq!(Index::open(&file(&[(1, 1), (2, 5)]), NODE, 1, &mut room).unwrap().known(), [(1, 1), (2, 5)]);
    for bad in [&[(2, 1), (1, 1)][..], &[(1, 1), (1, 2)], &[(1, 0)]] {
        assert_eq!(Index::open(&file(bad), NODE, 1, &mut room).err(), Some(Error::Format), "{bad:?}");
    }
    // A count that does not match the length.
    let mut f = file(&[(1, 1)]);
    f[51] = 2;
    let n = f.len() - 32;
    let h = Sha256::digest(&f[..n]);
    f[n..].copy_from_slice(&h);
    assert_eq!(Index::open(&f, NODE, 1, &mut room).err(), Some(Error::Format));
}

#[test]
fn a_generation_only_grows_and_the_room_is_the_callers() {
    let mut room = [(0, 0); 4];
    let mut i = filled(&mut room);
    assert_eq!(i.hold(5, 2), Err(Error::Lower { known: 3, given: 2 }));
    assert_eq!(i.hold(9, 0), Err(Error::Lower { known: 0, given: 0 }));
    assert_eq!((i.hold(5, 3), i.hold(5, 4)), (Ok(()), Ok(())));
    assert_eq!(i.hold(9, 1), Err(Error::Room { needed: 5 }));
    assert_eq!(i.known(), [(1, 1), (5, 4), (12, 2), (30, 1)], "a refusal changes nothing");
    assert_eq!((i.forget(12), i.forget(12)), (Some(2), None));
    assert_eq!(i.hold(9, 1), Ok(()));
    assert_eq!(i.known(), [(1, 1), (5, 4), (9, 1), (30, 1)]);
    // The root: lower is refused and what was seen stays.
    assert_eq!(i.see(40), Err(Error::Rollback { seen: 41, answered: 40 }));
    assert_eq!((i.see(41), i.see(50), i.newest()), (Ok(()), Ok(()), 50));
}

#[test]
fn findings_are_taken_into_the_index() {
    let mut room = [(0, 0); 8];
    let mut i = filled(&mut room);
    i.accept(Finding::New { object: 40, generation: 1 }).unwrap();
    i.accept(Finding::Newer { object: 12, known: 2, answered: 6 }).unwrap();
    i.accept(Finding::Gone { object: 1, known: 1 }).unwrap();
    // The owner said the object was stored anew: the index holds what the node lists.
    i.accept(Finding::Stale { object: 5, known: 3, answered: 1 }).unwrap();
    assert_eq!(i.known(), [(5, 1), (12, 6), (30, 1), (40, 1)]);
}

/// Many changes against a map, stored and opened again after each: the two never differ.
#[test]
fn the_index_follows_a_map_through_many_changes() {
    let (mut room, mut again) = ([(0, 0); 64], [(0, 0); 64]);
    let mut i = Index::new(NODE, 3, &mut room);
    let mut model: BTreeMap<u32, u64> = BTreeMap::new();
    let (mut x, mut file) = (0x9e37_79b9_7f4a_7c15u64, [0u8; 1024]);
    for step in 0..20_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let (object, g) = ((x >> 8) as u32 % 96, (x >> 40) % 5);
        if x % 3 == 0 {
            assert_eq!(i.forget(object), model.remove(&object), "step {step}");
        } else {
            let known = model.get(&object).copied().unwrap_or(0);
            let expect = if g == 0 || g < known {
                Err(Error::Lower { known, given: g })
            } else if known == 0 && model.len() == 64 {
                Err(Error::Room { needed: 65 })
            } else {
                model.insert(object, g);
                Ok(())
            };
            assert_eq!(i.hold(object, g), expect, "step {step}");
        }
        assert!(i.known().iter().copied().eq(model.iter().map(|(o, g)| (*o, *g))), "step {step}");
        if step % 97 == 0 {
            let n = i.store(&mut file).unwrap();
            let back = Index::open(&file[..n], NODE, 3, &mut again).unwrap();
            assert_eq!(back.known(), i.known());
        }
    }
}
