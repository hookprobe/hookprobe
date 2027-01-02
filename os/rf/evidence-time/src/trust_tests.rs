// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
use super::*;
use crate::{relate, Relation, Scale};

/// Made-up figures: no drift was measured on any board.
const CFG: Config = Config { drift_ppm: 100, max_resync_step_us: 3_600_000_000, limit_us: 250_000 };
const NOON: u64 = 1_798_200_000_000_000;
const SECOND: u64 = 1_000_000;

fn says(source: Source, wall_us: u64, uncertainty_us: u64) -> Answer {
    Answer { wall_us, uncertainty_us, source, vouch: Vouch::Nothing }
}
fn kept(wall_us: u64, uncertainty_us: u64) -> Answer {
    Answer { vouch: Vouch::KeptFromConfirmed, ..says(Source::Rtc, wall_us, uncertainty_us) }
}
fn clock() -> TrustedClock {
    TrustedClock::new(CFG).unwrap()
}
fn interval(c: &TrustedClock, mono_us: u64) -> (u64, u64) {
    let i = c.stamp(mono_us, 0).0.interval().expect("a bound");
    (i.earliest_us, i.latest_us)
}

#[test]
fn one_way_alone_gives_an_estimate_and_no_bound() {
    let mut c = clock();
    assert_eq!(c.trust(), Trust::Unknown);
    assert_eq!(c.offer(SECOND, says(Source::Rtc, NOON, 10)), Outcome::Waiting);
    assert_eq!(c.trust(), Trust::Own);
    // as often as the network says it, and by whatever protocol, it is one way
    for (at, source) in [(2, Source::Sntp), (3, Source::Sntp), (4, Source::Ptp)] {
        assert_eq!(c.offer(at * SECOND, says(source, NOON + at * SECOND, 10)), Outcome::Waiting);
        assert_eq!(c.trust(), Trust::Network);
    }
    let (s, trust) = c.stamp(5 * SECOND, 0);
    assert_eq!((s.wall_us, s.uncertainty_us, trust), (Some(NOON + 5 * SECOND), UNBOUNDED, Trust::Network));
    // the board's clock does not take the network's place
    assert_eq!(c.offer(6 * SECOND, says(Source::Rtc, NOON - 99 * SECOND, 10)), Outcome::Waiting);
    assert_eq!((c.trust(), c.stamp(6 * SECOND, 0).0.wall_us), (Trust::Network, Some(NOON + 6 * SECOND)));
    let mut c = clock();
    assert_eq!(c.offer(SECOND, says(Source::Gnss, NOON, 10)), Outcome::Waiting);
    assert_eq!(c.trust(), Trust::Network, "a satellite receiver alone is one way too");
}

#[test]
fn two_ways_that_agree_confirm_and_the_bound_holds_what_either_allows() {
    let mut c = clock();
    c.offer(0, says(Source::Sntp, NOON, 1_000));
    // ten seconds later the first is carried forward and wider by 1 001 µs of drift
    let got = c.offer(10 * SECOND, says(Source::Gnss, NOON + 10 * SECOND + 2_000, 100));
    assert!(matches!(got, Outcome::Confirmed(_)), "{got:?}");
    assert_eq!(c.trust(), Trust::Confirmed);
    assert_eq!(interval(&c, 10 * SECOND), (NOON + 10 * SECOND - 2_002, NOON + 10 * SECOND + 2_100));
    assert_eq!(c.stamp(10 * SECOND, 0).0.source, Source::Gnss, "the more certain of the two is named");
}

#[test]
fn touching_is_agreeing_and_a_microsecond_more_is_not() {
    for (apart, agrees) in [(1_100, true), (1_101, false)] {
        for sign in [1i64, -1] {
            let mut c = clock();
            c.offer(SECOND, says(Source::Sntp, NOON, 1_000));
            let got = c.offer(SECOND, says(Source::Gnss, NOON.wrapping_add_signed(sign * apart), 100));
            assert_eq!(matches!(got, Outcome::Confirmed(_)), agrees, "{got:?}");
            assert_eq!(got == Outcome::Disagrees, !agrees);
            assert_eq!(c.trust(), if agrees { Trust::Confirmed } else { Trust::Network });
        }
    }
}

#[test]
fn the_boards_own_clock_counts_only_if_it_was_kept_from_confirmed_time() {
    let mut c = clock();
    c.offer(0, says(Source::Sntp, NOON, 1_000));
    assert_eq!(c.offer(0, says(Source::Rtc, NOON, 1_000)), Outcome::Waiting);
    assert_eq!(c.trust(), Trust::Network, "it may have been set from the same network");
    assert!(matches!(c.offer(0, kept(NOON + 500, 2_000)), Outcome::Confirmed(_)));
    assert_eq!(interval(&c, 0), (NOON - 1_500, NOON + 2_500));
    // a word that fits another kind of source says nothing
    for (source, vouch) in [(Source::Sntp, Vouch::KeptFromConfirmed), (Source::Gnss, Vouch::SignedAndFresh), (Source::Rtc, Vouch::SignedAndFresh)] {
        let mut c = clock();
        assert_eq!(c.offer(0, Answer { vouch, ..says(source, NOON, 10) }), Outcome::Waiting);
        assert!(c.trust() < Trust::Confirmed);
    }
}

#[test]
fn of_several_that_agree_the_closest_pair_counts() {
    // the ways are looked at in a set order, so either of the two may come first
    for (network, satellite) in [(4_000, 1_000), (1_000, 4_000)] {
        let mut c = clock();
        c.offer(0, says(Source::Sntp, NOON, network));
        c.last[1] = Some((0, says(Source::Gnss, NOON, satellite)));
        assert!(matches!(c.offer(0, kept(NOON, 2_000)), Outcome::Confirmed(_)));
        assert_eq!(interval(&c, 0), (NOON - 2_000, NOON + 2_000));
    }
    // of two as close, the first is named
    let mut c = clock();
    c.offer(0, says(Source::Sntp, NOON, 1_000));
    c.last[1] = Some((0, says(Source::Gnss, NOON, 1_000)));
    c.offer(0, kept(NOON, 1_001));
    assert_eq!(c.stamp(0, 0).0.source, Source::Sntp);
}

#[test]
fn a_signed_and_fresh_answer_is_enough() {
    let mut c = clock();
    let signed = Answer { vouch: Vouch::SignedAndFresh, ..says(Source::Sntp, NOON, 500) };
    assert!(matches!(c.offer(0, signed), Outcome::Confirmed(_)));
    assert_eq!((c.trust(), interval(&c, 0)), (Trust::Confirmed, (NOON - 500, NOON + 500)));
    assert_eq!(c.offer(0, signed), Outcome::NotTaken(Refusal::NotBetter));
}

#[test]
fn the_owners_word_stands_against_a_confirmed_clock() {
    let mut c = clock();
    c.offer(0, says(Source::Sntp, NOON, 1_000));
    c.offer(0, says(Source::Gnss, NOON, 1_000));
    // it fits, and is less certain: nothing to take
    assert_eq!(c.offer(0, says(Source::Owner, NOON + 60 * SECOND, 60 * SECOND)), Outcome::NotTaken(Refusal::NotBetter));
    assert_eq!(c.offer(0, says(Source::Owner, NOON + 60 * SECOND + 1_000, 60 * SECOND)), Outcome::NotTaken(Refusal::NotBetter), "the ends touch");
    // one microsecond outside both bounds it contradicts
    let other = says(Source::Owner, NOON + 60 * SECOND + 1_001, 60 * SECOND);
    assert!(matches!(c.offer(0, other), Outcome::Confirmed(Taken { disagreed: false, .. })));
    assert_eq!(interval(&c, 0), (NOON + 1_001, NOON + 120 * SECOND + 1_001));
    // a day off, far above the step a clock takes from anybody else
    let day = says(Source::Owner, NOON - 86_400 * SECOND, 60 * SECOND);
    assert!(matches!(c.offer(SECOND, day), Outcome::Confirmed(_)));
    assert_eq!((c.trust(), c.stamp(SECOND, 0).0.source), (Trust::Confirmed, Source::Owner));
    // and what the other ways said before is gone: the satellites have to say it again
    assert_eq!(c.offer(SECOND, says(Source::Sntp, NOON + SECOND, 1_000)), Outcome::Waiting);
}

#[test]
fn what_cannot_be_a_date_is_not_used() {
    let mut c = clock();
    for a in [says(Source::None, NOON, 1), says(Source::Node, NOON, 1), says(Source::Sntp, NOON, UNBOUNDED), says(Source::Owner, NOON, UNBOUNDED)] {
        assert_eq!(c.offer(0, a), Outcome::Unusable);
    }
    assert_eq!(c.trust(), Trust::Unknown);
    // at the end of the scale nothing wraps round into agreement
    c.offer(0, says(Source::Sntp, u64::MAX - 5, 10));
    assert_eq!(c.offer(0, says(Source::Gnss, 5, 10)), Outcome::Disagrees);
}

#[test]
fn nothing_expires_by_a_time_that_is_not_confirmed() {
    let mut c = clock();
    assert_eq!(c.passed(0, 1), Passed::CannotTell);
    c.offer(0, says(Source::Sntp, NOON, 10));
    assert_eq!(c.passed(0, NOON - 86_400 * SECOND), Passed::CannotTell, "the network alone ends nothing");
    c.offer(0, says(Source::Gnss, NOON, 10));
    assert_eq!([NOON - 11, NOON - 10, NOON + 10, NOON + 11].map(|t| c.passed(0, t)), [Passed::Yes, Passed::CannotTell, Passed::CannotTell, Passed::No]);
}

/// A small generator of our own, for the simulations.
struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

/// A network that lies as well as it can: it knows what the satellites said, and puts each
/// answer at the edge of that, always to the same side, with a bound small enough to be
/// wanted. The satellites are right to within what they state.
#[test]
fn a_false_network_cannot_lead_the_clock_away() {
    let (mut c, mut rng) = (clock(), Rng(7));
    let (mut taken, mut outside) = (0, 0);
    for step in 0..20_000u64 {
        let mono = step * 60 * SECOND;
        // the oscillator runs fast by all it may: less true time passed than it counted
        let truth = NOON + mono - mono / 10_001;
        let within = 500 + rng.below(5_000);
        let said = truth + rng.below(2 * within + 1) - within;
        let mut offer = |answer| taken += matches!(c.offer(mono, answer), Outcome::Confirmed(_)) as u32;
        offer(says(Source::Gnss, said, within));
        let claimed = 1 + rng.below(400);
        let lie = said + within + claimed;
        offer(says(Source::Sntp, lie, claimed));
        outside += (lie - claimed > truth) as u32;
        if let Some(i) = c.stamp(mono, 0).0.interval() {
            assert!(i.earliest_us <= truth && truth <= i.latest_us, "step {step}: {i:?} leaves out {truth}");
        }
    }
    assert_eq!(c.trust(), Trust::Confirmed);
    assert!(taken > 5_000, "{taken}: the false answers were to be taken often");
    assert!(outside > 19_000, "{outside}: with the bound of the newer one of the two, the true time would have been outside");
}

#[test]
fn a_node_time_is_dated_by_the_nodes_own_clock() {
    let mut node = Clock::new(CFG).unwrap();
    // a unit's moment: 40 s on the node's clock, to within 300 µs
    let seen = Stamp { mono_us: 7, wall_us: Some(40 * SECOND), uncertainty_us: 300, source: Source::Node };
    let undated = node.date(&seen);
    assert_eq!((undated.mono_us, undated.wall_us, undated.source), (7, None, Source::None));
    node.offer(100 * SECOND, Reading { wall_us: NOON, uncertainty_us: 1_000, source: Source::Gnss, authenticated: true }).unwrap();
    let dated = node.date(&seen);
    // 60 s before the clock was set: 6 001 µs of drift, over the 300 µs too
    assert_eq!(dated, Stamp { mono_us: 7, wall_us: Some(NOON - 60 * SECOND), uncertainty_us: 1_000 + 6_001 + 300, source: Source::Gnss });
    // with no bound on the node's clock there is none on the date
    assert_eq!(node.date(&Stamp { uncertainty_us: UNBOUNDED, ..seen }).uncertainty_us, UNBOUNDED);
    assert_eq!(node.date(&Stamp { uncertainty_us: u32::MAX as u64 + 1, ..seen }).uncertainty_us, UNBOUNDED);
    // what has a date, or nothing, is left alone
    for s in [dated, undated] {
        assert_eq!(node.date(&s), s);
    }
}

#[test]
fn a_node_time_and_a_date_are_never_compared() {
    let at = |source| Stamp { mono_us: 0, wall_us: Some(NOON), uncertainty_us: 10, source };
    assert_eq!([Source::None, Source::Node, Source::Owner, Source::Rtc].map(|s| s.scale()), [None, Some(Scale::Node), Some(Scale::Common), Some(Scale::Common)]);
    assert!(matches!(relate(&at(Source::Node), &at(Source::Node)), Relation::Overlapping(_)));
    assert_eq!(relate(&at(Source::Node), &at(Source::Sntp)), Relation::Unknown);
    let later = |source| Stamp { wall_us: Some(NOON + 1_000), ..at(source) };
    assert!(crate::Span::new(&at(Source::Node), &later(Source::Node)).is_some());
    assert_eq!(crate::Span::new(&at(Source::Node), &later(Source::Sntp)), None);

    // and one never corrects the other: the clock starts again on the other scale
    let mut c = Clock::new(CFG).unwrap();
    let read = |source, wall_us, uncertainty_us| Reading { wall_us, uncertainty_us, source, authenticated: true };
    c.offer(0, read(Source::Sntp, NOON, 10)).unwrap();
    assert_eq!(c.offer(SECOND, read(Source::Node, 5 * SECOND, 900)), Ok(Taken { step_us: None, provisional: false, disagreed: false }));
    assert_eq!((c.stamp(2 * SECOND, 0).wall_us, c.source()), (Some(6 * SECOND), Source::Node));
    assert_eq!(c.offer(SECOND, Reading { authenticated: false, ..read(Source::Sntp, NOON, 1) }), Err(Refusal::NotAuthenticated));
    c.forget_node_time();
    assert_eq!(c.state(), State::Never);
    c.offer(0, read(Source::Sntp, NOON, 10)).unwrap();
    c.forget_node_time();
    assert_eq!(c.state(), State::Synchronised, "a date outlives the node that handed it out");
}
