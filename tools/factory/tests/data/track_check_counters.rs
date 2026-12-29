// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// A count of a tracker, and who makes room when several senders were heard at one moment.
// An example of what an rf-test run writes. factory-watch.yml tries the fault check with it (ADR 0084 A6).
use track_check::several::{Report, Setup, Step, Tracker};
use track_check::{Limits, Place};

fn tracker<const N: usize>() -> Tracker<N, 10_000_000> {
    let limits = Limits { max_knots10: 600, place_error_m: 100 };
    Tracker::new(Setup { limits, time_slack_ms: 0, forget_after_ms: 60_000, together_ms: 60_000 }).unwrap()
}

fn report(key: u32) -> Report<10_000_000> {
    Report { key, place: Place { lat: 0, lon: 0 }, at_ms: 1_000 }
}

#[test]
fn a_report_without_a_verdict_is_counted() {
    let mut t = tracker::<1>();
    assert_eq!(t.report(&report(1)), Ok(Step::First));
    // no time has passed, so there is no speed to rule on
    assert_eq!(t.report(&report(1)), Ok(Step::Unknown));
    assert_eq!(t.stats().unknown, 1);
}

#[test]
fn of_senders_heard_at_one_moment_the_one_placed_first_makes_room() {
    let mut t = tracker::<2>();
    // 3 takes the place of 1, and 4 the place of 2, although 3 now sits before it in the table
    for key in [1, 2, 3, 4] {
        assert_eq!(t.report(&report(key)), Ok(Step::First));
    }
    assert_eq!(t.report(&report(3)), Ok(Step::Unknown));
    assert_eq!(t.report(&report(2)), Ok(Step::First));
}
