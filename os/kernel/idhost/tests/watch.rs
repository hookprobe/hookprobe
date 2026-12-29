// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What is said, exactly when, and an ordinary month in which nothing is.
use heqk_idhost::watch::*;

fn ip(n: u16) -> [u8; 16] {
    let mut a = [0; 16];
    a[..2].copy_from_slice(&n.to_be_bytes());
    a
}
fn kinds(f: [Option<Finding>; 2]) -> Vec<(Kind, Option<u64>, usize)> {
    f.iter().flatten().map(|f| (f.kind, f.user, f.count)).collect()
}
type W = Watch<4>;

#[test]
fn guessing() {
    assert_eq!((SOON, HOUR, DAY), (600, 3_600, 86_400));
    let mut w = W::new();
    for i in 0..9 {
        assert_eq!(w.see(Seen::Refused, ip(1), 100 + i, true), [None; 2]);
    }
    // the tenth counts while the first is less than ten minutes old
    assert_eq!(kinds(w.clone().see(Seen::Refused, ip(1), 100 + SOON, true)), []);
    assert_eq!(kinds(w.clone().see(Seen::Refused, ip(2), 109, true)), []);
    let f = w.see(Seen::Refused, ip(1), 99 + SOON, true);
    assert_eq!((kinds(f), f[0].unwrap().address), (vec![(Kind::Guessing, None, 10)], ip(1)));
    // once an hour, however long it goes on
    let said: usize = (0..3 * HOUR - 1).map(|i| kinds(w.see(Seen::Refused, ip(1), 100 + SOON + i, true)).len()).sum();
    assert_eq!(said, 2);
    assert_eq!(kinds(w.see(Seen::Refused, ip(1), 99 + SOON + 3 * HOUR, true)), [(Kind::Guessing, None, 10)]);
}

#[test]
fn a_few_from_each_of_many() {
    let mut w = W::new();
    for i in 0..7 {
        assert_eq!(w.see(Seen::Refused, ip(i), 100 + u64::from(i), true), [None; 2]);
    }
    assert_eq!(kinds(w.clone().see(Seen::Refused, ip(3), 200, true)), []);
    assert_eq!(kinds(w.clone().see(Seen::Refused, ip(7), 100 + HOUR, true)), []);
    assert_eq!(kinds(w.see(Seen::Refused, ip(7), 99 + HOUR, true)), [(Kind::Spread, None, 8)]);
    // more addresses than there are places: the table goes on working, and it is said once an hour
    let said: Vec<_> = (0..2000).flat_map(|i| kinds(w.see(Seen::Refused, ip(100 + i), 100 + HOUR + u64::from(i), true))).collect();
    assert_eq!(said, []);
    assert_eq!(kinds(w.see(Seen::Refused, ip(1), 99 + 2 * HOUR, true)), [(Kind::Spread, None, 32)]);
}

#[test]
fn in_after_all() {
    for (refused, later, said) in [(4, 1, false), (5, 1, true), (5, SOON - 1, true), (5, SOON, false)] {
        let mut w = W::new();
        for _ in 0..refused {
            w.see(Seen::Refused, ip(1), 100, true);
        }
        assert_eq!(kinds(w.clone().see(Seen::SignedIn(3), ip(2), 100 + later, true)), []);
        assert_eq!(kinds(w.see(Seen::SignedIn(3), ip(1), 100 + later, true)), if said { vec![(Kind::AfterRefusals, Some(3), 5)] } else { vec![] });
        assert_eq!(kinds(w.see(Seen::SignedIn(3), ip(1), 100 + later, true)), []);
        // a second person from there is news again
        assert_eq!(kinds(w.see(Seen::SignedIn(4), ip(1), 100 + later, true)).len(), usize::from(said));
    }
}

#[test]
fn a_stolen_session_or_key() {
    for (seen, kind) in [(Seen::CopiedKey as fn(u64) -> Seen, Kind::CopiedKey), (Seen::SessionElsewhere, Kind::SessionElsewhere)] {
        let mut w = W::new();
        assert_eq!(kinds(w.see(seen(3), ip(1), 100, true)), [(kind, Some(3), 1)]);
        assert_eq!(kinds(w.see(seen(3), ip(2), 99 + HOUR, true)), []);
        assert_eq!(kinds(w.see(seen(4), ip(1), 101, true)), [(kind, Some(4), 1)]);
        assert_eq!(kinds(w.see(seen(3), ip(1), 100 + HOUR, true)), [(kind, Some(3), 1)]);
    }
}

#[test]
fn a_new_passkey() {
    // after refusals at this address, whoever they were about
    let mut w = W::new();
    for _ in 0..3 {
        assert_eq!(kinds(w.see(Seen::KeyAdded(3), ip(1), 100, true)), []);
        w.see(Seen::Refused, ip(1), 100, true);
    }
    assert_eq!(kinds(w.clone().see(Seen::KeyAdded(3), ip(2), 101, true)), []);
    assert_eq!(kinds(w.clone().see(Seen::KeyAdded(3), ip(1), 100 + HOUR, true)), []);
    assert_eq!(kinds(w.see(Seen::KeyAdded(3), ip(1), 99 + HOUR, true)), [(Kind::KeyAfterRefusals, Some(3), 3)]);
    assert_eq!(kinds(w.see(Seen::KeyAdded(3), ip(1), 99 + HOUR, true)), []);
    // from a new place
    let mut w = W::new();
    w.see(Seen::SignedIn(3), ip(1), 100, true);
    assert_eq!(kinds(w.see(Seen::KeyAdded(3), ip(1), 101, true)), []); // the first day: everything is new
    w.see(Seen::SignedIn(3), ip(2), DAY, true);
    assert_eq!(kinds(w.clone().see(Seen::KeyAdded(3), ip(1), 100 + DAY, true)), []);
    assert_eq!(kinds(w.clone().see(Seen::KeyAdded(3), ip(2), 99 + DAY, true)), []);
    assert_eq!(kinds(w.clone().see(Seen::KeyAdded(3), ip(2), 100 + DAY, true)), [(Kind::KeyFromNewPlace, Some(3), 1)]);
    // a day later that place is not new
    w.see(Seen::SignedIn(3), ip(2), 3 * HOUR + DAY, true);
    assert_eq!(kinds(w.see(Seen::KeyAdded(3), ip(2), 2 * DAY, true)), []);
    // of the old places the one used least recently is forgotten first
    for (i, day) in [(3, 2), (4, 2), (3, 3), (4, 3), (5, 3)] {
        w.see(Seen::SignedIn(3), ip(i), day * DAY, true);
    }
    assert_eq!(kinds(w.clone().see(Seen::KeyAdded(3), ip(2), 3 * DAY, true)), []);
    assert_eq!(kinds(w.clone().see(Seen::KeyAdded(3), ip(1), 3 * DAY, true)), [(Kind::KeyFromNewPlace, Some(3), 3)]);
    // a thief who comes from many addresses does not make them forgotten
    for i in 100..200 {
        w.see(Seen::SignedIn(3), ip(i), 3 * DAY + u64::from(i), true);
    }
    assert_eq!(kinds(w.see(Seen::KeyAdded(3), ip(199), 3 * DAY + 200, true)), [(Kind::KeyFromNewPlace, Some(3), 3)]);
}

/// What was seen last counts, not what was seen first.
#[test]
fn the_newest_counts() {
    // an area that is tried again
    let mut w = W::new();
    for (area, t, n) in [(0, 100, 0), (0, 99 + SOON, 0), (1, 100 + SOON, 0), (2, 101 + SOON, 1)] {
        assert_eq!(kinds(w.see(Seen::NotPermitted(3, area), ip(1), t, true)).len(), n, "{area}");
    }
    // a guesser who goes on is not pushed out of the full table by those who came later
    let mut w = W::new();
    for _ in 0..9 {
        w.see(Seen::Refused, ip(1), 100, false);
    }
    for i in 2..33 {
        w.see(Seen::Refused, ip(i), 100 + u64::from(i), false);
    }
    w.see(Seen::Refused, ip(1), 200, false);
    w.see(Seen::Refused, ip(40), 201, false);
    assert_eq!(kinds(w.see(Seen::Refused, ip(1), 202, true))[0], (Kind::Guessing, None, 10));
}

/// Without room nothing is said, and nothing is lost.
#[test]
fn no_room_to_say_it() {
    let refuse = |w: &mut W| for i in 0..10 { w.see(Seen::Refused, ip(i / 9), 100, false); };
    let seen = [Seen::Refused, Seen::SignedIn(3), Seen::CopiedKey(3), Seen::SessionElsewhere(3), Seen::KeyAdded(3)];
    for (seen, kind) in seen.into_iter().zip([Kind::Guessing, Kind::AfterRefusals, Kind::CopiedKey, Kind::SessionElsewhere, Kind::KeyAfterRefusals]) {
        let mut w = W::new();
        refuse(&mut w);
        assert_eq!(kinds(w.see(seen, ip(0), 101, false)), []);
        assert_eq!(kinds(w.see(seen, ip(0), 101, true)).first().map(|k| k.0), Some(kind));
        assert_eq!(kinds(w.see(seen, ip(0), 101, true)), []);
    }
    let mut w = W::new();
    for area in 0..3 {
        w.see(Seen::NotPermitted(3, area), ip(0), 100, false);
    }
    assert_eq!(kinds(w.see(Seen::NotPermitted(3, 0), ip(0), 100, true)), [(Kind::Probing, Some(3), 3)]);
    let mut w = W::new();
    for i in 0..8 {
        w.see(Seen::Refused, ip(i), 100, false);
    }
    assert_eq!(kinds(w.see(Seen::Refused, ip(0), 100, true)), [(Kind::Spread, None, 8)]);
    assert_eq!(kinds(Watch::<0>::new().see(Seen::CopiedKey(1), ip(0), 1, false)), []);
}

#[test]
fn trying_every_door() {
    let mut w = W::new();
    for i in 0..50 {
        assert_eq!(kinds(w.see(Seen::NotPermitted(3, i % 2), ip(1), 100, true)), []);
    }
    assert_eq!(kinds(w.clone().see(Seen::NotPermitted(4, 7), ip(1), 101, true)), []);
    assert_eq!(kinds(w.clone().see(Seen::NotPermitted(3, 7), ip(1), 100 + SOON, true)), []);
    assert_eq!(kinds(w.see(Seen::NotPermitted(3, 7), ip(1), 99 + SOON, true)), [(Kind::Probing, Some(3), 3)]);
    assert_eq!(kinds(w.see(Seen::NotPermitted(3, 8), ip(1), 99 + SOON, true)), []);
}

#[test]
fn more_people_than_places() {
    let mut w = W::new();
    for user in 1..=5 {
        w.see(Seen::CopiedKey(user), ip(1), 100 + user, true);
    }
    // the fifth took the place of the first, who was quiet for longest
    assert_eq!(kinds(w.see(Seen::CopiedKey(2), ip(1), 110, true)), []);
    assert_eq!(kinds(w.see(Seen::CopiedKey(1), ip(1), 110, true)), [(Kind::CopiedKey, Some(1), 1)]);
    // whoever is seen again stays, although they came first
    let mut w = W::new();
    for (user, now) in [(1, 100), (2, 101), (3, 102), (4, 103), (1, 104), (5, 105)] {
        w.see(Seen::CopiedKey(user), ip(1), now, true);
    }
    assert_eq!(kinds(w.see(Seen::CopiedKey(1), ip(1), 106, true)), []);
    assert_eq!(kinds(w.see(Seen::CopiedKey(2), ip(1), 107, true)), [(Kind::CopiedKey, Some(2), 1)]);
    // no room at all: said every time, and nothing breaks
    let mut none = Watch::<0>::new();
    assert_eq!(kinds(none.see(Seen::CopiedKey(1), ip(1), 1, true)), [(Kind::CopiedKey, Some(1), 1)]);
    assert_eq!(kinds(none.see(Seen::KeyAdded(1), ip(1), 1, true)), []);
}

/// Made up, not measured: sixteen people for thirty days. Everybody signs in a few times a day from an office, from home and
/// from a phone whose address changes, one try in fifty fails, sometimes twice in a row, and once a week somebody opens a
/// page their role does not allow.
#[test]
fn an_ordinary_month() {
    let mut w = Watch::<16>::new();
    let (mut x, mut said, mut events) = (88172645463325252u64, vec![], 0);
    let mut dice = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    for hour in 0..30 * 24 {
        if !(7..22).contains(&(hour % 24)) {
            continue;
        }
        let mut now = hour * HOUR;
        for user in 0..16 {
            now += 1 + dice(200);
            if dice(4) > 0 {
                continue;
            }
            let from = match dice(10) {
                0..=5 => ip(1),
                6..=8 => ip(100 + user as u16),
                _ => ip(1000 + dice(5000) as u16),
            };
            let mut see = |s, now| {
                events += 1;
                said.extend(w.see(s, from, now, true).into_iter().flatten());
            };
            if dice(50) == 0 {
                see(Seen::Refused, now);
                if dice(3) == 0 {
                    see(Seen::Refused, now + 5);
                }
            }
            see(Seen::SignedIn(user), now + 9);
            if dice(400) == 0 {
                see(Seen::NotPermitted(user, dice(9) as u8), now + 20);
            }
        }
    }
    assert!(events > 1500, "{events}");
    assert_eq!(said, []);
}

#[test]
fn techniques() {
    let all = [Kind::Guessing, Kind::Spread, Kind::AfterRefusals, Kind::CopiedKey, Kind::SessionElsewhere, Kind::KeyAfterRefusals, Kind::KeyFromNewPlace, Kind::Probing];
    assert_eq!(all.map(Kind::technique), ["T1110", "T1110.003", "T1078", "T1078", "T1539", "T1098", "T1098", "T1078"]);
}
