// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Two counts of a tracker: reports without a verdict, and senders that had to make room.
// An example of what an rf-test run writes. factory-watch.yml tries the fault check with it (ADR 0084 A6).
use track_check::several::{Report, Setup, Step, Tracker};
use track_check::{Limits, Place};

fn report(key: u32, at_ms: u64) -> Report<10_000_000> {
    Report { key, place: Place { lat: 0, lon: 0 }, at_ms }
}

#[test]
fn what_has_no_verdict_and_who_made_room_is_counted() {
    let limits = Limits { max_knots10: 600, place_error_m: 100 };
    let mut one = Tracker::<1, 10_000_000>::new(Setup { limits, time_slack_ms: 0, forget_after_ms: 60_000, together_ms: 60_000 }).unwrap();
    assert_eq!(one.report(&report(1, 1_000)), Ok(Step::First));
    // no time has passed, so there is no speed to rule on
    assert_eq!(one.report(&report(1, 1_000)), Ok(Step::Unknown));
    assert_eq!((one.stats().unknown, one.stats().evicted), (1, 0));
    // the table has one place
    assert_eq!(one.report(&report(2, 2_000)), Ok(Step::First));
    assert_eq!((one.stats().unknown, one.stats().evicted), (1, 1));
}
