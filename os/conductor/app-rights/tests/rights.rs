// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The bytes here are written by hand from the format's description, not with `write`.
use app_rights::{read, write, Kind, Refusal, Rights, LEN, MOST, OFFSET};

fn area(rights: &[(u8, u32)]) -> [u8; LEN] {
    let mut a = [0; LEN];
    (a[0], a[1]) = (1, rights.len() as u8);
    for (i, (k, n)) in rights.iter().enumerate() {
        a[8 + 16 * i] = *k;
        a[12 + 16 * i..16 + 16 * i].copy_from_slice(&n.to_le_bytes());
    }
    a
}

#[test]
fn it_lies_in_the_reserved_part_of_the_manifest() {
    assert_eq!((OFFSET, LEN), (72, 136));
    const { assert!(OFFSET + LEN <= 256) };
}

#[test]
fn the_page_server_has_exactly_its_two_rights() {
    let r = read(&area(&[(1, 2), (2, 64)])).unwrap();
    assert_eq!(r, Rights { io_pages: 2, front_kib: 64, ..Rights::NONE });
    assert_eq!([r.web_kib, r.store_kib, r.timer_s, r.memory_kib, r.line], [0; 5]);
}

#[test]
fn the_publishing_program_has_memory_of_its_own() {
    let r = read(&area(&[(1, 16), (6, 1000)])).unwrap();
    assert_eq!(r, Rights { io_pages: 16, memory_kib: 1000, ..Rights::NONE });
    assert_eq!(Kind::Memory.limits(), (64, 2048));
    assert_eq!(read(&area(&[(6, 1000)])), Err(Refusal::NoIo));
}

#[test]
fn a_connector_has_one_connection_and_never_two() {
    let r = read(&area(&[(1, 9), (7, 1)])).unwrap();
    assert_eq!(r, Rights { io_pages: 9, line: 1, ..Rights::NONE });
    assert_eq!(Kind::Line.limits(), (1, 1));
    assert_eq!(read(&area(&[(1, 9), (7, 2)])), Err(Refusal::Amount));
    assert_eq!(read(&area(&[(7, 1)])), Err(Refusal::NoIo));
    assert!(r.more_than(&Rights { line: 0, ..r }), "an update that wants it newly asks the owner");
    assert!(!Rights { line: 0, ..r }.more_than(&r));
}

#[test]
fn nothing_written_means_no_rights() {
    assert_eq!(read(&[0; LEN]), Ok(Rights::NONE));
    assert_eq!(write(&Rights::NONE), Ok([0; LEN]));
    assert_eq!(read(&area(&[])), Err(Refusal::Format), "no rights have one form only");
}

#[test]
fn every_set_of_rights_has_one_form() {
    for set in 0..128u32 {
        let mut by_hand = vec![];
        for (i, k) in Kind::ALL.into_iter().enumerate() {
            if set >> i & 1 == 1 {
                by_hand.push((k as u8, k.limits().1));
            }
        }
        if by_hand.is_empty() {
            continue;
        }
        let a = area(&by_hand);
        if set & 1 == 0 {
            assert_eq!(read(&a), Err(Refusal::NoIo), "{set}");
            continue;
        }
        let r = read(&a).unwrap();
        assert_eq!(write(&r).unwrap(), a);
    }
}

#[test]
fn an_amount_outside_the_limits_is_refused_on_both_sides() {
    for k in Kind::ALL {
        let (least, most) = k.limits();
        for (n, good) in [(0, false), (least - 1, false), (least, true), (most, true), (most + 1, false), (u32::MAX, false)] {
            let set = if k == Kind::Io { vec![(1, n)] } else { vec![(1, 1), (k as u8, n)] };
            let got = read(&area(&set));
            assert_eq!(got.is_ok(), good, "{k:?} {n}");
            if !good {
                assert_eq!(got, Err(Refusal::Amount));
            }
        }
    }
    assert_eq!(write(&Rights { io_pages: 17, ..Rights::NONE }), Err(Refusal::Amount));
    assert_eq!(write(&Rights { store_kib: 1, ..Rights::NONE }), Err(Refusal::NoIo));
}

#[test]
fn unknown_twice_or_out_of_order_refuses_the_package() {
    for k in [0, 8, 9, 255] {
        assert_eq!(read(&area(&[(1, 1), (k, 10)])), Err(Refusal::Kind));
    }
    assert_eq!(read(&area(&[(1, 1), (1, 1)])), Err(Refusal::Order));
    assert_eq!(read(&area(&[(3, 1), (1, 1)])), Err(Refusal::Order));
    let mut a = area(&[(1, 1)]);
    a[0] = 2;
    assert_eq!(read(&a), Err(Refusal::Format));
    a = area(&[(1, 1)]);
    a[1] = MOST as u8 + 1;
    assert_eq!(read(&a), Err(Refusal::Format));
}

#[test]
fn every_byte_that_must_be_zero_is_checked() {
    let good = area(&[(1, 1), (5, 60)]);
    assert!(read(&good).is_ok());
    let used = [0, 1, 8, 12, 13, 14, 15, 24, 28, 29, 30, 31];
    for i in (0..LEN).filter(|i| !used.contains(i)) {
        let mut a = good;
        a[i] = 1;
        assert_eq!(read(&a), Err(Refusal::Reserved), "byte {i}");
    }
}

#[test]
fn a_changed_bit_is_refused_or_gives_other_rights_never_the_same() {
    let good = area(&[(1, 2), (2, 64), (4, 100)]);
    let was = read(&good).unwrap();
    for bit in 0..LEN * 8 {
        let mut a = good;
        a[bit / 8] ^= 1 << (bit % 8);
        if let Ok(r) = read(&a) {
            assert_ne!(r, was);
            assert_eq!(write(&r).unwrap(), a, "what is read has this form only");
        }
    }
}

#[test]
fn an_update_that_wants_more_asks_again() {
    let old = Rights { io_pages: 2, store_kib: 100, timer_s: 60, ..Rights::NONE };
    assert!(!old.more_than(&old));
    assert!(!Rights::NONE.more_than(&old));
    assert!(old.more_than(&Rights::NONE));
    assert!(Rights { store_kib: 101, ..old }.more_than(&old));
    assert!(!Rights { store_kib: 99, ..old }.more_than(&old));
    assert!(Rights { memory_kib: 64, ..old }.more_than(&old));
    let large = Rights { memory_kib: 1000, ..old };
    assert!(Rights { memory_kib: 1001, ..old }.more_than(&large) && !Rights { memory_kib: 999, ..old }.more_than(&large));
    assert!(Rights { web_kib: 1, store_kib: 1, ..old }.more_than(&old), "less of one does not pay for another");
    assert!(Rights { timer_s: 59, ..old }.more_than(&old), "called more often");
    assert!(!Rights { timer_s: 61, ..old }.more_than(&old));
    assert!(!Rights { timer_s: 0, ..old }.more_than(&old), "giving the clock up");
    assert!(Rights { timer_s: 86_400, ..old }.more_than(&Rights { timer_s: 0, ..old }));
}
