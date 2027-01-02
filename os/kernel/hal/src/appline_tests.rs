// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
extern crate std;
use super::*;
use std::{collections::BTreeMap, vec, vec::Vec};

type L = Line<3, 16>;
const SAID: Said = Said { ready: false, time: None, answer: None, send: &[], over: None };
const READY_NOW: Said = Said { ready: true, ..SAID };

fn up(now: u64) -> L {
    let mut l = L::new();
    assert_eq!(l.open(now, true, true), Ok(()));
    assert!(l.opened(now));
    assert_eq!(l.heard(now, &READY_NOW), (None, true));
    l
}

#[test]
fn what_is_written_is_read_and_nothing_else() {
    let mut b = [0; 64];
    for said in [
        SAID,
        Said { time: Some(7), send: b"abc", ..SAID },
        Said { answer: Some((9, b"yes")), send: b"more", ..READY_NOW },
        Said { answer: Some((9, b"")), over: Some("the other side hung up"), ..SAID },
    ] {
        let n = said.write(&mut b).unwrap();
        assert_eq!(Said::read(&b[..n]), Some(said));
        // the head of it alone is nothing
        let head = if said.answer.is_some() { SAID_HEAD } else { 9 };
        for cut in 0..head {
            assert_eq!(Said::read(&b[..cut]), None, "{cut}");
        }
        assert_eq!(said.write(&mut vec![0; n - 1]), None);
    }
    // flags nobody knows, ready and over at the same time, an answer that is longer than all of it
    for bad in [&[8u8, 0, 0, 0, 0, 0, 0, 0, 0][..], &[3, 0, 0, 0, 0, 0, 0, 0, 0], &[4, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 255, 255]] {
        assert_eq!(Said::read(bad), None);
    }
    // a reason goes to a page of the owner: no letters that could do something there
    for bad in [&b"a\nb"[..], b"\xff", &[b'x'; MAX_REASON + 1]] {
        let raw = [&[OVER, 0, 0, 0, 0, 0, 0, 0, 0][..], bad].concat();
        assert_eq!(Said::read(&raw).unwrap().over, Some("no reason that can be shown"));
    }
    let random = [5; 32];
    for told in [Told::Opened { random: &random, setting: b"all of it" }, Told::Came(b"x"), Told::Took, Told::Closed] {
        let n = told.write(1_800_000_000, &mut b).unwrap();
        assert_eq!(Told::read(&b[..n]), Some((1_800_000_000, told)));
    }
    assert_eq!(Told::read(&[CAME, 0, 0, 0, 0, 0, 0, 0, 0]), None);
    assert_eq!(Told::read(&[9, 0, 0, 0, 0, 0, 0, 0, 0]), None);
    let n = question(3, 4, b"why", &mut b).unwrap();
    assert_eq!(read_question(&b[..n]), Some((3, 4, &b"why"[..])));
    // the largest answer of the identity store and a record of TLS fit in the largest exchange memory
    assert!(SAID_HEAD + 16 * 1024 + 8 * 1024 <= crate::appabi::Io::new(crate::appabi::IO_PAGES_MAX).unwrap().out_max());
}

#[test]
fn addresses_that_nobody_may_enter() {
    let own = [[10, 0, 0, 5], [192, 168, 7, 1]];
    for good in [[10, 0, 1, 20], [192, 168, 7, 2], [172, 16, 0, 1], [100, 64, 0, 1], [9, 9, 9, 9], [223, 1, 1, 1]] {
        assert!(may_reach(good, 3306, &own), "{good:?}");
        assert!(!may_reach(good, 0, &own));
    }
    for bad in [
        [0, 0, 0, 0], [0, 1, 2, 3], [127, 0, 0, 1], [127, 9, 9, 9], [169, 254, 169, 254], [169, 254, 0, 1], [192, 0, 0, 192], [168, 63, 129, 16], [100, 100, 100, 200],
        [224, 0, 0, 1], [239, 1, 1, 1], [255, 255, 255, 255], own[0], own[1],
    ] {
        assert!(!may_reach(bad, 3306, &own), "{bad:?}");
    }
}

#[test]
fn it_opens_only_with_the_time_and_good_random_numbers() {
    let mut l = L::new();
    assert_eq!(l.open(0, false, true), Err(NotYet::NoTime));
    assert_eq!(l.open(0, true, false), Err(NotYet::NoRandom));
    assert_eq!(l.open(0, false, false), Err(NotYet::NoTime));
    assert!(l.is_shut() && !l.opened(0), "what nobody began is not taken");
    assert_eq!(l.open(0, true, true), Ok(()));
    assert_eq!(l.open(0, true, true), Err(NotYet::Open));
    assert!(l.opened(5) && !l.opened(5));
    assert_eq!(l.open(5, true, true), Err(NotYet::Open));
}

#[test]
fn the_pause_grows_and_an_answer_ends_it() {
    let (mut l, mut now) = (L::new(), 0);
    let mut pauses = vec![];
    for _ in 0..11 {
        assert_eq!(l.open(now, true, true), Ok(()));
        assert!(!l.too_slow(now + OPEN_MS - 1) && l.too_slow(now + OPEN_MS));
        now += OPEN_MS;
        assert_eq!(l.shut(now), None);
        assert_eq!(l.shut(now), None, "twice is once");
        let from = (now..).step_by(1000).find(|t| l.open(*t, false, true) != Err(NotYet::Pause)).unwrap();
        pauses.push((from - now) / 1000);
        now = from;
    }
    assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);
    // a door that opens and throws out again is no better
    assert_eq!(l.open(now, true, true), Ok(()));
    assert!(l.opened(now) && l.heard(now, &READY_NOW).1);
    l.shut(now);
    assert_eq!(l.open(now + PAUSE_MAX_MS - 1, true, true), Err(NotYet::Pause));
    // one that held for a minute is
    now += PAUSE_MAX_MS;
    assert_eq!(l.open(now, true, true), Ok(()));
    assert!(l.opened(now) && l.heard(now, &READY_NOW).1);
    now += HELD_MS;
    l.shut(now);
    assert_eq!((l.open(now + PAUSE_MS - 1, true, true), l.open(now + PAUSE_MS, true, true)), (Err(NotYet::Pause), Ok(())));
}

#[test]
fn one_question_at_a_time_and_each_gets_its_own_answer() {
    let mut l = up(0);
    assert!(l.ask(0, 71, b"first") && l.ask(1, 72, b"second") && l.ask(2, 73, b""));
    assert!(!l.ask(2, 74, b"one too many"));
    let (n, q) = l.give().map(|(n, q)| (n, q.to_vec())).unwrap();
    assert_eq!(q, b"first");
    assert!(l.give().is_none());
    assert_eq!(l.heard(3, &Said { send: b"bytes", ..SAID }), (None, true));
    assert!(l.give().is_none());
    assert_eq!(l.heard(4, &Said { answer: Some((n, b"yes")), ..SAID }), (Some(71), true));
    assert!(l.give().is_none(), "it is not ready again yet");
    assert!(!l.ask(4, 74, &[0; 17]) && l.ask(4, 74, &[0; 16]), "too long, and the longest");
    assert_eq!(l.heard(5, &READY_NOW), (None, true));
    let (m, q) = l.give().unwrap();
    assert_eq!((m > n, q), (true, &b"second"[..]));
    // the answer to the one before, once more
    assert_eq!(l.heard(6, &Said { answer: Some((n, b"yes")), ..SAID }), (None, false));
    assert_eq!(l.shut(6), Some(72));
}

#[test]
fn a_program_that_breaks_the_rules_loses_the_connection() {
    let asked = || {
        let mut l = up(0);
        assert!(l.ask(0, 71, b"q"));
        let n = l.give().unwrap().0;
        (l, n)
    };
    // an answer that nobody asked for
    assert_eq!(up(0).heard(0, &Said { answer: Some((1, b"yes")), ..READY_NOW }), (None, false));
    assert_eq!(up(0).heard(0, &Said { answer: Some((0, b"yes")), ..READY_NOW }), (None, false));
    let (mut l, n) = asked();
    assert_eq!(l.heard(0, &Said { answer: Some((n + 1, b"yes")), ..READY_NOW }), (None, false));
    assert_eq!(l.shut(0), Some(71), "and the one who asked hears no");
    // it wants another question while it has one
    let (mut l, _) = asked();
    assert_eq!(l.heard(0, &READY_NOW), (None, false));
    // it gives up, with and without an answer
    let (mut l, n) = asked();
    assert_eq!(l.heard(0, &Said { answer: Some((n, b"yes")), over: Some("x"), ..SAID }), (Some(71), false));
    assert_eq!(l.shut(0), None);
    let (mut l, _) = asked();
    assert_eq!(l.heard(0, &Said { over: Some("x"), ..SAID }), (None, false));
    assert_eq!(l.shut(0), Some(71));
    // without a connection it has nothing to say
    assert_eq!(l.heard(0, &READY_NOW), (None, false));
}

#[test]
fn nobody_waits_for_ever() {
    // no connection
    let mut l = L::new();
    assert!(l.ask(0, 71, b"a") && l.ask(5, 72, b"b"));
    assert_eq!(l.given_up(ASK_MS - 1), None);
    assert_eq!((l.given_up(ASK_MS), l.given_up(ASK_MS)), (Some(71), None));
    assert_eq!(l.given_up(ASK_MS + 5), Some(72));
    // open, and never ready; then ready, answered, and not ready again
    assert_eq!(l.open(0, true, true), Ok(()));
    assert!(l.opened(100));
    assert!(l.heard(200, &SAID).1 && !l.too_slow(100 + READY_MS - 1) && l.too_slow(100 + READY_MS));
    assert!(l.heard(300, &READY_NOW).1 && !l.too_slow(u64::MAX - 1), "with nothing to do it may be silent");
    let t = 1_000_000;
    assert!(l.ask(t, 73, b"c") && l.ask(t, 74, b"d"));
    let n = l.give().unwrap().0;
    assert!(!l.too_slow(t + ASK_MS - 1) && l.too_slow(t + ASK_MS));
    // the one that it has is not given up by itself: nobody knows whether it was done
    assert_eq!((l.given_up(t + ASK_MS), l.given_up(t + ASK_MS)), (Some(74), None));
    assert_eq!(l.heard(t + 9, &Said { answer: Some((n, b"")), ..SAID }), (Some(73), true));
    assert!(!l.too_slow(t + 9 + READY_MS - 1) && l.too_slow(t + 9 + READY_MS));
    assert!(l.heard(t + 50, &SAID).1 && l.too_slow(t + 9 + READY_MS), "to say something is not to be ready");
}

/// Any order of everything, a program that lies every now and then, and a network that breaks: everybody who asked hears exactly
/// once, in time, and an answer only to their own question.
#[test]
fn everybody_hears_exactly_once() {
    for seed in 1..400u64 {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut dice = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let (mut l, mut now, mut asker) = (L::new(), 0u64, 0u32);
        let mut waits: BTreeMap<u32, u64> = BTreeMap::new();
        let mut has: Option<(u64, u32)> = None; // what the program was given
        for _ in 0..600 {
            now += dice(900);
            let mut heard: Vec<(u32, bool)> = vec![];
            if l.too_slow(now) {
                heard.extend(l.shut(now).map(|a| (a, false)));
                has = None;
            }
            while let Some(a) = l.given_up(now) {
                heard.push((a, false));
            }
            match dice(8) {
                0 | 1 => {
                    asker += 1;
                    if l.ask(now, asker, &asker.to_le_bytes()) {
                        waits.insert(asker, now);
                    } else {
                        assert_eq!(waits.len() - heard.len(), 3);
                    }
                }
                2 => drop(l.open(now, dice(4) != 0, dice(4) != 0)),
                3 => drop(l.opened(now)),
                4 if dice(4) == 0 => {
                    heard.extend(l.shut(now).map(|a| (a, false)));
                    has = None;
                }
                5 => {
                    if let Some((n, q)) = l.give() {
                        assert!(has.is_none());
                        has = Some((n, u32::from_le_bytes(q.try_into().unwrap())));
                    }
                }
                _ => {
                    let number = match has {
                        Some((n, _)) if dice(8) != 0 => Some(n),
                        _ if dice(10) == 0 => Some(dice(20)),
                        _ => None,
                    };
                    let over = (dice(12) == 0).then_some("x");
                    let said = Said { ready: over.is_none() && dice(3) != 0, answer: number.map(|n| (n, &b""[..])), over, ..SAID };
                    let (who, goes_on) = l.heard(now, &said);
                    if let Some(who) = who {
                        assert_eq!(has.take(), Some((number.unwrap(), who)), "the answer to their own question");
                        heard.push((who, true));
                    }
                    if !goes_on {
                        heard.extend(l.shut(now).map(|a| (a, false)));
                        has = None;
                    }
                }
            }
            for (who, _) in heard {
                let since = waits.remove(&who).expect("once");
                assert!(now - since <= ASK_MS + 900, "in time");
            }
            assert!(waits.len() <= 3);
        }
        // and at the end nobody is left
        now += ASK_MS;
        let mut left = l.shut(now).into_iter().count();
        left += std::iter::from_fn(|| l.given_up(now)).count();
        assert_eq!(left, waits.len());
    }
}
