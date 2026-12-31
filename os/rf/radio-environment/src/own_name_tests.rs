// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Made-up names and addresses throughout: no scan was recorded.

use super::*;
use crate::{CHANSPEC_BAND_2G4, CHANSPEC_BAND_5G};

const HOME: &[u8] = b"harbour-lane";
const GUEST: &[u8] = b"harbour-lane-guest";
/// The two addresses the node serves its names from.
const OURS: [[u8; 6]; 2] = [[0x02, 0x00, 0x5E, 0x00, 0x00, 0x01], [0x02, 0x00, 0x5E, 0x00, 0x00, 0x02]];
const CH6: u16 = CHANSPEC_BAND_2G4 | 6;
const CH36: u16 = CHANSPEC_BAND_5G | 36;

fn key() -> Key {
    Key::new(0x0123_4567_89AB_CDEF, 0x0F1E_2D3C_4B5A_6978)
}

/// A made-up address that is not ours.
fn other(n: u32) -> [u8; 6] {
    let n = n.to_be_bytes();
    [0x02, 0x00, 0x5E, n[1] | 0x80, n[2], n[3]]
}

fn watch(cfg: Config) -> Watch<2, 4> {
    Watch::new(cfg, key(), &[HOME, GUEST], &OURS).unwrap()
}

fn close<const N: usize, const A: usize>(w: &mut Watch<N, A>) -> Vec<Change> {
    let mut out = Vec::new();
    w.close(|c| out.push(c));
    out
}

/// One pass in which these outside addresses carry our first name on channel 6.
fn pass(w: &mut Watch<2, 4>, outside: &[[u8; 6]]) -> Vec<Change> {
    w.on_network(HOME, &OURS[0], CH6);
    for address in outside {
        assert_eq!(w.on_network(HOME, address, CH6), Sighting::Outside { name: 0 });
    }
    close(w)
}

fn said(name: u8, seen_in: u8, of_passes: u8, places_held: u8, places_now: u8) -> Change {
    Change::Outside(Outside { name, seen_in, of_passes, places_held, places_now, on_2g4: true, on_5g: false, on_other: false })
}

/// Whether two addresses mark the same place under one of our names, found from the
/// outside: with two of two passes needed, one in each pass is held only if they do.
fn share_a_place(key: Key, name: usize, a: [u8; 6], b: [u8; 6]) -> bool {
    let mut w: Watch<2, 0> = Watch::new(Config { passes: 2, needed: 2 }, key, &[HOME, GUEST], &[]).unwrap();
    w.on_network([HOME, GUEST][name], &a, CH6);
    assert!(close(&mut w).is_empty());
    w.on_network([HOME, GUEST][name], &b, CH6);
    !close(&mut w).is_empty()
}

#[test]
fn a_watch_that_cannot_work_is_refused() {
    let make = |cfg, names: &[&[u8]], addresses: &[[u8; 6]]| Watch::<2, 2>::new(cfg, key(), names, addresses).map(|_| ());
    let cfg = Config::default();
    assert_eq!((cfg.passes, cfg.needed), (4, 3));
    assert_eq!(make(cfg, &[HOME], &OURS), Ok(()));
    for bad in [Config { passes: 0, needed: 0 }, Config { passes: 9, needed: 3 }, Config { passes: 4, needed: 0 }, Config { passes: 4, needed: 5 }] {
        assert_eq!(make(bad, &[HOME], &OURS), Err(Error::Config));
    }
    assert_eq!(make(Config { passes: 8, needed: 8 }, &[HOME], &OURS), Ok(()));
    assert_eq!(make(Config { passes: 1, needed: 1 }, &[HOME], &OURS), Ok(()));
    assert_eq!(make(cfg, &[], &OURS), Err(Error::Names));
    assert_eq!(make(cfg, &[HOME, GUEST, b"third"], &OURS), Err(Error::Names));
    assert_eq!(make(cfg, &[HOME, GUEST], &OURS), Ok(()));
    // a name of no length would match every network that hides its name
    assert_eq!(make(cfg, &[HOME, b""], &OURS), Err(Error::Name));
    assert_eq!(make(cfg, &[&[b'n'; 33]], &OURS), Err(Error::Name));
    assert_eq!(make(cfg, &[&[b'n'; 32]], &OURS), Ok(()));
    assert_eq!(make(cfg, &[HOME, HOME], &OURS), Err(Error::SameNameTwice));
    assert_eq!(make(cfg, &[HOME], &[OURS[0], OURS[1], other(1)]), Err(Error::Addresses));
    // no address of our own: allowed, and every sighting of the name is then outside
    assert_eq!(make(cfg, &[HOME], &[]), Ok(()));
    assert_eq!(watch(cfg).config(), cfg);
}

#[test]
fn a_network_is_ours_outside_our_set_or_not_our_name() {
    let mut w = watch(Config::default());
    assert_eq!(w.on_network(HOME, &OURS[0], CH6), Sighting::Ours { name: 0 });
    assert_eq!(w.on_network(HOME, &OURS[1], CH36), Sighting::Ours { name: 0 });
    assert_eq!(w.on_network(GUEST, &OURS[1], CH36), Sighting::Ours { name: 1 });
    assert_eq!(w.on_network(HOME, &other(1), CH6), Sighting::Outside { name: 0 });
    assert_eq!(w.on_network(GUEST, &other(1), CH6), Sighting::Outside { name: 1 });
    // room for an address that was not handed in is not the address of all zeros
    let mut roomy: Watch<1, 4> = Watch::new(Config::default(), key(), &[HOME], &OURS).unwrap();
    assert_eq!(roomy.on_network(HOME, &[0; 6], CH6), Sighting::Outside { name: 0 });
    // one byte of the address is enough
    let mut near = OURS[0];
    near[5] ^= 1;
    assert_eq!(w.on_network(HOME, &near, CH6), Sighting::Outside { name: 0 });
    // byte for byte: a shorter name, a longer one, another case, a hidden name
    for name in [&HOME[..HOME.len() - 1], b"harbour-lane ", b"Harbour-Lane", b"harbour-lane-gues", b"", b"someone-else"] {
        assert_eq!(w.on_network(name, &other(2), CH6), Sighting::NotOurName, "{name:?}");
        assert_eq!(w.on_network(name, &OURS[0], CH6), Sighting::NotOurName, "{name:?}");
    }
    assert_eq!(w.stats(), Stats { networks: 18, ours: 3, outside: 3, ..Stats::default() });
    // a name of the full 32 bytes is compared whole
    let long = [b'n'; 32];
    let mut w: Watch<1, 1> = Watch::new(Config::default(), key(), &[&long], &OURS[..1]).unwrap();
    assert_eq!(w.on_network(&long, &other(1), CH6), Sighting::Outside { name: 0 });
    assert_eq!(w.on_network(&long[..31], &other(1), CH6), Sighting::NotOurName);
}

#[test]
fn it_is_said_once_when_it_has_held_and_once_when_it_has_stopped() {
    let mut w = watch(Config::default());
    let there = [other(7)];
    assert_eq!(pass(&mut w, &there), []);
    assert_eq!(pass(&mut w, &there), []);
    assert!(!w.stands(0));
    // the third pass of four
    assert_eq!(pass(&mut w, &there), [said(0, 3, 4, 1, 1)]);
    assert!(w.stands(0) && !w.stands(1) && !w.stands(9));
    // it stays, and is not said again
    for _ in 0..10 {
        assert_eq!(pass(&mut w, &there), []);
    }
    // it stops: three passes still hold a mark, the fourth holds none
    for _ in 0..3 {
        assert_eq!(pass(&mut w, &[]), []);
        assert!(w.stands(0));
    }
    assert_eq!(pass(&mut w, &[]), [Change::NoLonger(NoLonger { name: 0, of_passes: 4 })]);
    assert!(!w.stands(0));
    assert_eq!(pass(&mut w, &[]), []);
    // and comes back: said again after three passes
    assert_eq!((pass(&mut w, &there), pass(&mut w, &there)), (vec![], vec![]));
    assert_eq!(pass(&mut w, &there), [said(0, 3, 4, 1, 1)]);
    let stats = w.stats();
    assert_eq!((stats.passes, stats.said_outside, stats.said_no_longer, stats.outside, stats.ours), (21, 2, 1, 16, 21));
}

#[test]
fn a_pass_that_missed_it_is_allowed_for_and_two_of_four_are_not_enough() {
    // seen, seen, missed, seen: three of the last four
    let mut w = watch(Config::default());
    let there = [other(7)];
    assert_eq!((pass(&mut w, &there), pass(&mut w, &there), pass(&mut w, &[])), (vec![], vec![], vec![]));
    assert_eq!(pass(&mut w, &there), [said(0, 3, 4, 1, 1)]);
    // every second pass: two of any four, never said
    let mut w = watch(Config::default());
    for n in 0..40 {
        assert_eq!(pass(&mut w, if n % 2 == 0 { &there } else { &[] }), [], "pass {n}");
    }
    // while it stands, a mark now and then keeps it standing
    let mut w = watch(Config::default());
    for _ in 0..3 {
        pass(&mut w, &there);
    }
    for n in 0..40 {
        assert_eq!(pass(&mut w, if n % 4 == 0 { &there } else { &[] }), [], "pass {n}");
        assert!(w.stands(0));
    }
    // other numbers: two of two, and one of one
    let mut w = watch(Config { passes: 2, needed: 2 });
    assert_eq!((pass(&mut w, &there), pass(&mut w, &[]), pass(&mut w, &there)), (vec![], vec![], vec![]));
    assert_eq!(pass(&mut w, &there), [said(0, 2, 2, 1, 1)]);
    let mut w = watch(Config { passes: 1, needed: 1 });
    assert_eq!(pass(&mut w, &there), [said(0, 1, 1, 1, 1)]);
    assert_eq!(pass(&mut w, &[]), [Change::NoLonger(NoLonger { name: 0, of_passes: 1 })]);
    // the longest look back: eight of eight
    let mut w = watch(Config { passes: 8, needed: 8 });
    for _ in 0..7 {
        assert_eq!(pass(&mut w, &there), []);
    }
    assert_eq!(pass(&mut w, &there), [said(0, 8, 8, 1, 1)]);
}

#[test]
fn our_own_addresses_and_other_names_never_count() {
    let mut w = watch(Config { passes: 1, needed: 1 });
    for _ in 0..20 {
        w.on_network(HOME, &OURS[0], CH6);
        w.on_network(GUEST, &OURS[1], CH36);
        w.on_network(b"someone-else", &other(3), CH6);
        w.on_network(b"", &other(4), CH6);
        assert_eq!(close(&mut w), []);
    }
    assert_eq!(w.stats(), Stats { passes: 20, networks: 80, ours: 40, ..Stats::default() });
}

#[test]
fn a_pass_given_up_neither_counts_nor_breaks_what_held() {
    let there = [other(7)];
    let mut w = watch(Config::default());
    pass(&mut w, &there);
    pass(&mut w, &there);
    // a pass that did not run to its end saw nothing of it
    w.on_network(HOME, &OURS[0], CH6);
    w.discard();
    assert_eq!(pass(&mut w, &there), [said(0, 3, 4, 1, 1)]);
    // and what a given-up pass did see is not counted
    let mut w = watch(Config::default());
    pass(&mut w, &there);
    for _ in 0..5 {
        w.on_network(HOME, &there[0], CH36);
        w.discard();
    }
    assert_eq!(pass(&mut w, &there), []);
    assert_eq!(pass(&mut w, &there), [said(0, 3, 4, 1, 1)]);
    assert_eq!((w.stats().passes, w.stats().discarded), (3, 5));
    // a mark made in a given-up pass is gone: the pass after it, which sees nothing,
    // is not a third pass with a mark
    let mut w = watch(Config::default());
    pass(&mut w, &there);
    pass(&mut w, &there);
    w.on_network(HOME, &there[0], CH6);
    w.discard();
    assert_eq!(pass(&mut w, &[]), []);
    assert!(!w.stands(0));
    // and so is the class seen in it: the pass that says it saw 2.4 GHz only
    let mut w = watch(Config::default());
    pass(&mut w, &there);
    pass(&mut w, &there);
    w.on_network(HOME, &there[0], CH36);
    w.discard();
    assert_eq!(pass(&mut w, &there), [said(0, 3, 4, 1, 1)]);
}

#[test]
fn each_name_is_watched_by_itself_and_said_in_the_order_of_the_list() {
    let mut w = watch(Config { passes: 2, needed: 2 });
    let both = |w: &mut Watch<2, 4>, home: bool, guest: bool| {
        if guest {
            w.on_network(GUEST, &other(9), CH36);
        }
        if home {
            w.on_network(HOME, &other(8), CH6);
        }
        close(w)
    };
    assert_eq!(both(&mut w, true, false), []);
    assert_eq!(both(&mut w, true, true), [said(0, 2, 2, 1, 1)]);
    let guest = Change::Outside(Outside { name: 1, seen_in: 2, of_passes: 2, places_held: 1, places_now: 1, on_2g4: false, on_5g: true, on_other: false });
    assert_eq!(both(&mut w, false, true), [guest]);
    assert!(w.stands(0) && w.stands(1));
    assert_eq!(both(&mut w, false, true), [Change::NoLonger(NoLonger { name: 0, of_passes: 2 })]);
    assert_eq!(both(&mut w, false, false), []);
    assert_eq!(both(&mut w, false, false), [Change::NoLonger(NoLonger { name: 1, of_passes: 2 })]);
    // both at once come out first name first, whatever the order they were seen in
    let mut w = watch(Config { passes: 1, needed: 1 });
    let out = both(&mut w, true, true);
    assert_eq!(out.len(), 2);
    assert!(matches!(out[0], Change::Outside(Outside { name: 0, .. })) && matches!(out[1], Change::Outside(Outside { name: 1, .. })));
    // a watch with room for two names and one in use says nothing for the empty room
    let mut w: Watch<2, 4> = Watch::new(Config { passes: 1, needed: 1 }, key(), &[HOME], &OURS).unwrap();
    w.on_network(HOME, &other(8), CH6);
    assert_eq!(close(&mut w).len(), 1);
    assert_eq!(close(&mut w), [Change::NoLonger(NoLonger { name: 0, of_passes: 1 })]);
}

#[test]
fn the_pass_that_says_it_states_how_many_places_and_which_classes() {
    // two outside addresses on two places, on two bands, and one on a third kind of band
    let (a, b) = (other(20), (21..200).map(other).find(|b| !share_a_place(key(), 0, other(20), *b)).expect("most addresses mark another place"));
    let mut w = watch(Config { passes: 2, needed: 2 });
    for round in 0..2 {
        w.on_network(HOME, &a, CH6);
        w.on_network(HOME, &a, CH6); // the same network reported twice in a pass marks once
        w.on_network(HOME, &b, CH36);
        let out = close(&mut w);
        if round == 0 {
            assert_eq!(out, []);
        } else {
            assert_eq!(out, [Change::Outside(Outside { name: 0, seen_in: 2, of_passes: 2, places_held: 2, places_now: 2, on_2g4: true, on_5g: true, on_other: false })]);
        }
    }
    // the classes are those of the pass that says it, not of the passes before
    let mut w = watch(Config { passes: 2, needed: 2 });
    w.on_network(HOME, &a, CH36);
    close(&mut w);
    assert_eq!(pass(&mut w, &[a]), [said(0, 2, 2, 1, 1)]);
    // one held, a second seen only in the pass that says it, on a band that is neither
    let mut w = watch(Config { passes: 2, needed: 2 });
    w.on_network(HOME, &a, CH36);
    close(&mut w);
    w.on_network(HOME, &a, CH36);
    w.on_network(HOME, &b, 0x4000 | 5);
    assert_eq!(close(&mut w), [Change::Outside(Outside { name: 0, seen_in: 2, of_passes: 2, places_held: 1, places_now: 2, on_2g4: false, on_5g: true, on_other: true })]);
}

#[test]
fn only_a_place_is_kept_so_another_address_on_the_same_place_is_taken_for_the_same() {
    let a = other(100);
    let twin = (101..5_000).map(other).find(|b| share_a_place(key(), 0, a, *b)).expect("one address in 64 shares its place");
    // one address every pass, and the two in turn, read alike
    let (mut one, mut two) = (watch(Config::default()), watch(Config::default()));
    for n in 0..12 {
        let turn = if n % 2 == 0 { a } else { twin };
        assert_eq!(pass(&mut one, &[a]), pass(&mut two, &[turn]), "pass {n}");
    }
    assert!(one.stands(0) && two.stands(0));
    // about one address in 64 shares a place with a given one
    let sharing = (101..6_501).filter(|n| share_a_place(key(), 0, a, other(*n))).count();
    assert!((60..=140).contains(&sharing), "{sharing} of 6400");
    // the place comes from the key: under another key other addresses share it
    let other_key = Key::new(1, 2);
    let under = |key: Key| (101..2_101).filter(|n| share_a_place(key, 0, a, other(*n))).collect::<Vec<u32>>();
    assert_ne!(under(key()), under(other_key));
    // and from the name: under our second name other addresses share it
    let for_name = |name| (101..2_101).filter(|n| share_a_place(key(), name, a, other(*n))).collect::<Vec<u32>>();
    assert_ne!(for_name(0), for_name(1));
}

#[test]
fn a_new_address_in_every_pass_is_rarely_taken_for_one_that_stays() {
    // a crowd passing: one outside address per pass, never the same one twice
    let mut w = watch(Config::default());
    let mut said_outside = 0;
    for n in 0..4_000 {
        said_outside += pass(&mut w, &[other(10_000 + n)]).iter().filter(|c| matches!(c, Change::Outside(_))).count();
    }
    // three of four passes on one place by chance: a few times in thousands of passes
    assert!(said_outside <= 12, "{said_outside}");
    // one that stays among the crowd is said, once
    let mut w = watch(Config::default());
    let mut said_outside = 0;
    for n in 0..400 {
        said_outside += pass(&mut w, &[other(7), other(20_000 + n)]).iter().filter(|c| matches!(c, Change::Outside(_))).count();
    }
    assert_eq!((said_outside, w.stats().said_no_longer), (1, 0));
}

#[test]
fn what_is_said_is_a_low_candidate_that_names_no_one_and_alerts_nothing() {
    let outside = Outside { name: 0, seen_in: 3, of_passes: 4, places_held: 1, places_now: 1, on_2g4: true, on_5g: false, on_other: false };
    assert_eq!((outside.stage(), outside.confidence(), outside.privacy_class()), (Stage::Detection, Confidence::Low, PrivacyClass::PublicBroadcast));
    assert!(!outside.raises_threat_alert_alone() && !outside.establishes_identity());
    let gone = NoLonger { name: 0, of_passes: 4 };
    assert_eq!((gone.stage(), gone.confidence()), (Stage::Detection, Confidence::Low));
    assert!(!gone.raises_threat_alert_alone() && !gone.establishes_identity());
    // the watch is of a fixed size whatever it has seen: 8 bytes a pass and name of marks
    let before = core::mem::size_of::<Watch<2, 4>>();
    assert!(before < 400, "{before}");
}

/// The passes are kept in a ring. Every length of it has to fill and to let go again.
#[test]
fn a_memory_of_any_length_fills_and_empties() {
    for passes in 1..=8 {
        let cfg = Config { passes, needed: passes };
        let mut w = watch(cfg);
        assert_eq!(w.config(), cfg);
        for n in 1..passes {
            assert_eq!(pass(&mut w, &[other(1)]), [], "pass {n} of {passes}");
        }
        assert_eq!(pass(&mut w, &[other(1)]), [said(0, passes, passes, 1, 1)], "{passes}");
        assert!(w.stands(0));
        // it is over when the last pass that saw it is out of the memory
        for n in 1..passes {
            assert_eq!(pass(&mut w, &[]), [], "quiet pass {n} of {passes}");
        }
        assert_eq!(pass(&mut w, &[]).len(), 1, "{passes}");
        assert!(!w.stands(0));
    }
}
