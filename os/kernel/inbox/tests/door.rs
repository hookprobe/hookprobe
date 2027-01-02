// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

use inbox::door::*;
use std::net::IpAddr;

fn a(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

#[test]
fn whoever_has_more_than_one_place_gives_way_first() {
    let mut p = Places::<4>::new();
    // a visitor with a slow phone, and somebody with many connections
    assert_eq!(p.take(1, a("192.0.2.1"), 0), Some(0));
    for (who, at) in (2..5).zip(1..) {
        assert!(p.take(who, a("198.51.100.7"), at * 10).is_some());
    }
    for n in 0..200 {
        let now = 100 + n * 50; // ten seconds of it
        assert!(p.take(10 + n as usize, a("198.51.100.7"), now).is_some(), "theirs, at the cost of their own");
        assert_eq!(p.of(1), Some(0), "the slow visitor was pushed out after {now} ms");
    }
    // and the next visitor does not wait for anybody
    assert!(p.take(500, a("192.0.2.2"), 10_101).is_some());
    assert_eq!(p.of(1), Some(0));
    assert_eq!(p.free(1), Some(0));
    assert_eq!((p.of(1), p.free(1)), (None, None));
}

#[test]
fn four_different_senders_give_way_after_two_seconds_the_longest_first() {
    for from in [[None; 5], [a("192.0.2.1"), a("192.0.2.2"), a("192.0.2.3"), a("192.0.2.4"), a("192.0.2.5")]] {
        let mut p = Places::<4>::new();
        for (who, from) in from.iter().take(4).enumerate() {
            assert_eq!(p.take(who, *from, who as u64), Some(who));
        }
        assert_eq!(p.take(9, from[4], GIVE_WAY_MS), None);
        assert_eq!(p.take(9, from[4], GIVE_WAY_MS + 1), Some(0));
        assert_eq!((p.of(0), p.of(9)), (None, Some(0)));
    }
}

#[test]
fn rubbish_from_one_sender_leaves_the_others_their_starts() {
    let mut s = Starts::new();
    let (mut theirs, mut others) = (0, 0);
    // ten a second from one sender, and every five seconds a visitor
    for n in 0..6000u64 {
        let now = n * 100;
        theirs += u32::from(s.one(a("198.51.100.7"), now));
        if n % 50 == 49 {
            assert!(s.one(a(&format!("192.0.2.{}", n % 250)), now + 1), "a visitor is sent away after {now} ms");
            others += 1;
        }
    }
    assert_eq!((theirs, others), (10 * SENDER_STARTS, 120));
    // an IPv6 household is one sender
    let mut s = Starts::new();
    let went = (0..50u64).filter(|n| s.one(a(&format!("2001:db8::{n:x}")), n * 1000)).count();
    assert_eq!(went, SENDER_STARTS as usize);
    assert!(s.one(a("2001:db8:0:1::1"), 50_000));
}

#[test]
fn all_together_have_ten_in_a_row_and_then_one_a_second() {
    for known in [false, true] {
        let mut s = Starts::new();
        let from = |n: u64| if known { a(&format!("10.0.{}.{}", n / 250, n % 250)) } else { None };
        let went = (0..1000u64).filter(|n| s.one(from(*n), 5_000 + n * 100)).count();
        assert!((109..=110).contains(&went), "{went} in 100 s");
        // after a long time without any, not more than ten
        assert_eq!((0..50).filter(|n| s.one(from(2000 + n), 10_000_000)).count(), STARTS as usize);
    }
}
