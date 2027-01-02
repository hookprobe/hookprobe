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
    assert_eq!([r.web_kib, r.store_kib, r.timer_s, r.memory_kib, r.line, r.pages, r.service_kib], [0; 7]);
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
fn handing_pages_to_the_website_is_a_yes_or_a_no() {
    let r = read(&area(&[(1, 4), (8, 1)])).unwrap();
    assert_eq!(r, Rights { io_pages: 4, pages: 1, ..Rights::NONE });
    assert_eq!(Kind::Pages.limits(), (1, 1));
    assert_eq!(read(&area(&[(1, 4), (8, 2)])), Err(Refusal::Amount), "how much is the kernel's limit, not the package's");
    assert_eq!(read(&area(&[(8, 1)])), Err(Refusal::NoIo));
    assert!(r.more_than(&Rights { pages: 0, ..r }), "an update that wants it newly asks the owner");
    assert!(!Rights { pages: 0, ..r }.more_than(&r));
}

#[test]
fn a_program_serves_people_with_an_account_or_the_owner_never_both() {
    // a program that serves accounts, with its five rights
    let five = [(1, 16), (4, 16 * 1024), (5, 60), (6, 2048), (9, 700)];
    let r = read(&area(&five)).unwrap();
    assert_eq!(r, Rights { io_pages: 16, store_kib: 16 * 1024, timer_s: 60, memory_kib: 2048, service_kib: 700, ..Rights::NONE });
    assert_eq!(write(&r).unwrap(), area(&five));
    assert_eq!(Kind::Service.limits(), (1, 1024));
    assert_eq!(read(&area(&[(9, 700)])), Err(Refusal::NoIo));

    let both = area(&[(1, 2), (3, 8), (9, 8)]);
    assert_eq!(read(&both), Err(Refusal::Both));
    let asked = Rights { io_pages: 2, web_kib: 8, service_kib: 8, ..Rights::NONE };
    assert_eq!(write(&asked), Err(Refusal::Both), "the signer is refused what the kernel would refuse");
    assert!(read(&area(&[(1, 2), (3, 8)])).is_ok() && read(&area(&[(1, 2), (9, 8)])).is_ok());

    let web = Rights { io_pages: 2, web_kib: 50, ..Rights::NONE };
    let service = Rights { io_pages: 2, service_kib: 50, ..Rights::NONE };
    assert!(service.more_than(&web) && web.more_than(&service), "one does not stand for the other");
    assert!(Rights { service_kib: 51, ..service }.more_than(&service) && !Rights { service_kib: 49, ..service }.more_than(&service));
}

#[test]
fn nine_kinds_and_eight_places() {
    assert_eq!(Kind::ALL.map(|k| k as u8), [1, 2, 3, 4, 5, 6, 7, 8, 9], "the numbers are the format");
    assert_eq!((MOST, Kind::ALL.len()), (8, 9));
    let least = |k: Kind| k.limits().0;
    let set = |without: Option<Kind>| {
        let mut by_hand = vec![];
        let mut r = Rights::NONE;
        for k in Kind::ALL.into_iter().filter(|k| Some(*k) != without) {
            by_hand.push((k as u8, least(k)));
            *match k {
                Kind::Io => &mut r.io_pages,
                Kind::Front => &mut r.front_kib,
                Kind::Web => &mut r.web_kib,
                Kind::Store => &mut r.store_kib,
                Kind::Timer => &mut r.timer_s,
                Kind::Memory => &mut r.memory_kib,
                Kind::Line => &mut r.line,
                Kind::Pages => &mut r.pages,
                Kind::Service => &mut r.service_kib,
            } = least(k);
        }
        (by_hand, r)
    };

    // all nine have no form: the signer is told so, and no right is left out without a word
    let (nine, all) = set(None);
    assert_eq!((nine.len(), write(&all)), (9, Err(Refusal::TooMany)));

    // eight of nine: the two that fit are the ones without `Web` or without `Service`
    for without in Kind::ALL {
        let (by_hand, r) = set(Some(without));
        let a = area(&by_hand);
        let fits = match without {
            Kind::Web | Kind::Service => Ok(()),
            Kind::Io => Err(Refusal::NoIo),
            _ => Err(Refusal::Both),
        };
        assert_eq!(read(&a).map(|got| assert_eq!(got, r)), fits, "without {without:?}");
        assert_eq!(write(&r).map(|got| assert_eq!(got, a)), fits, "without {without:?}");
        if fits.is_ok() {
            assert_eq!((a[1], by_hand.len()), (8, 8));
            assert!(a[8 + 16 * 7..].iter().any(|b| *b != 0), "the last place is taken");
        }
    }
    // a count of nine in the bytes is no format at all
    let mut a = area(&set(Some(Kind::Service)).0);
    a[1] = 9;
    assert_eq!(read(&a), Err(Refusal::Format));
}

#[test]
fn nothing_written_means_no_rights() {
    assert_eq!(read(&[0; LEN]), Ok(Rights::NONE));
    assert_eq!(write(&Rights::NONE), Ok([0; LEN]));
    assert_eq!(read(&area(&[])), Err(Refusal::Format), "no rights have one form only");
}

#[test]
fn every_set_of_rights_has_one_form() {
    let mut seen = 0;
    for set in 0..1u32 << Kind::ALL.len() {
        let mut by_hand = vec![];
        for (i, k) in Kind::ALL.into_iter().enumerate() {
            if set >> i & 1 == 1 {
                by_hand.push((k as u8, k.limits().1));
            }
        }
        // nine have no form at all (`nine_kinds_and_eight_places`)
        if by_hand.is_empty() || by_hand.len() > MOST {
            continue;
        }
        let a = area(&by_hand);
        let (web, service) = (set >> 2 & 1 == 1, set >> 8 & 1 == 1);
        if set & 1 == 0 {
            assert_eq!(read(&a), Err(Refusal::NoIo), "{set}");
            continue;
        }
        if web && service {
            assert_eq!(read(&a), Err(Refusal::Both), "{set}");
            continue;
        }
        let r = read(&a).unwrap();
        assert_eq!(write(&r).unwrap(), a);
        seen += 1;
    }
    // with `Io`: every choice of the six others, and `Web`, `Service` or neither
    assert_eq!(seen, 64 * 3);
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
    for k in [0, 10, 11, 255] {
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
    assert!(Rights { pages: 1, store_kib: 1, ..old }.more_than(&old) && Rights { service_kib: 1, timer_s: 0, ..old }.more_than(&old));
    assert!(Rights { timer_s: 59, ..old }.more_than(&old), "called more often");
    assert!(!Rights { timer_s: 61, ..old }.more_than(&old));
    assert!(!Rights { timer_s: 0, ..old }.more_than(&old), "giving the clock up");
    assert!(Rights { timer_s: 86_400, ..old }.more_than(&Rights { timer_s: 0, ..old }));
}
