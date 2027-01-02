// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Pieces in any order come out in the one order, each byte once.
use heqk_site::early::Early;

/// What the kernel does with a piece (`siteapi::chunk`). `None`: refused.
fn give(e: &mut Early<4, 8>, out: &mut Vec<u8>, off: u64, piece: &[u8]) -> Option<u64> {
    let got = out.len() as u64;
    if off + piece.len() as u64 <= got {
        return Some(got);
    }
    if off != got {
        return e.keep(got, off, piece).then_some(got);
    }
    out.extend_from_slice(piece);
    while let Some(p) = e.take(out.len() as u64) {
        out.extend_from_slice(p);
    }
    Some(out.len() as u64)
}

#[test]
fn any_order_within_reach_gives_the_same_bytes() {
    let whole: Vec<u8> = (0..61).collect();
    let pieces: Vec<(u64, &[u8])> = whole.chunks(8).enumerate().map(|(i, p)| (i as u64 * 8, p)).collect();
    // every order of four pieces, for both halves of the upload
    for n in 0..24 {
        let mut order = vec![0, 1, 2, 3];
        let mut mixed = Vec::new();
        for (i, f) in [(4, 6), (3, 2), (2, 1), (1, 1)] {
            mixed.push(order.remove(n / f % i));
        }
        let (mut e, mut out) = (Early::new(), Vec::new());
        for half in [0, 4] {
            for k in &mixed {
                let (off, p) = pieces[half + k];
                assert!(give(&mut e, &mut out, off, p).is_some(), "{mixed:?}");
                assert!(give(&mut e, &mut out, off, p).is_some(), "the same again, because its answer was lost: {mixed:?}");
            }
        }
        assert_eq!(out, whole, "{mixed:?}");
    }
}

#[test]
fn what_is_not_early_or_has_no_place_is_refused() {
    let mut e = Early::<4, 8>::new();
    assert!(!e.keep(0, 0, b"now") && !e.keep(8, 0, b"late") && !e.keep(0, 8, b""), "not early, or nothing");
    assert!(!e.keep(0, 8, b"nine byte"), "longer than a place");
    assert!(!e.keep(0, 32, b"x") && e.keep(0, 31, b"x"), "as far ahead as there are places, and no farther");
    assert!(!e.keep(u64::MAX, 3, b"x") && e.keep(u64::MAX - 8, u64::MAX - 1, b"x"), "at the end of the numbers");
    let mut e = Early::<4, 8>::new();
    for off in 1..5 {
        assert!(e.keep(0, off, b"x"));
    }
    assert!(!e.keep(0, 5, b"x"), "all places are taken");
    assert!(e.keep(0, 4, b"yz"), "but for the same piece again");
    assert_eq!(e.take(4), Some(&b"yz"[..]));
    assert_eq!(e.take(4), None, "once");
    assert!(e.keep(3, 5, b"x") && e.keep(3, 6, b"x"), "the place that is free, and that of a piece whose turn went by");
    e.clear();
    assert!((0..40).all(|at| e.take(at).is_none()), "nothing of the last upload");
}
