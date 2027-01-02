// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
use super::*;

const S: u64 = 1_000_000;

fn cfg() -> Config {
    Config { answer_within_us: 2 * S, first_wait_us: S, longest_wait_us: 60 * S, silence_us: 5 * S, renew_after_us: 3_600 * S }
}
fn link() -> Link {
    Link::new(cfg()).unwrap()
}

#[test]
fn times_that_cannot_work_are_refused() {
    for bad in [
        Config { answer_within_us: 0, ..cfg() },
        Config { first_wait_us: 0, ..cfg() },
        Config { longest_wait_us: S - 1, ..cfg() },
    ] {
        assert!(Link::new(bad).is_none(), "{bad:?}");
    }
    assert!(Link::new(Config { longest_wait_us: S, ..cfg() }).is_some());
}

#[test]
fn it_asks_at_once_and_waits_for_the_answer_to_the_microsecond() {
    let mut l = link();
    assert!(!l.asking() && !l.open());
    assert_eq!(l.step(7, 0), Step::Ask);
    assert!(l.asking() && !l.open());
    assert_eq!(l.step(7 + 2 * S - 1, 0), Step::Nothing);
    assert!(l.asking());
    assert_eq!(l.step(7 + 2 * S, 0), Step::Nothing);
    assert!(!l.asking());
    assert_eq!(l.stats(), Stats { asked: 1, unanswered: 1, ..Stats::default() });
}

/// From the end of each call to the next one, with the same lot every time.
fn waits(lot: u32, calls: usize) -> Vec<u64> {
    let (mut l, mut now, mut out) = (link(), 0, Vec::new());
    assert_eq!(l.step(now, lot), Step::Ask);
    for _ in 0..calls {
        l.failed(now, lot);
        let State::Waiting { until } = l.state else { panic!() };
        assert_eq!(l.step(until - 1, lot), Step::Nothing);
        assert_eq!(l.step(until, lot), Step::Ask);
        out.push(until - now);
        now = until;
    }
    out
}

#[test]
fn waits_double_to_the_limit_and_half_of_each_is_drawn() {
    let whole: Vec<u64> = [1, 2, 4, 8, 16, 32, 60, 60].map(|s| s * S).to_vec();
    assert_eq!(waits(u32::MAX, 8), whole);
    assert_eq!(waits(0, 8), whole.iter().map(|w| w / 2).collect::<Vec<_>>());
    assert_eq!(waits(u32::MAX / 2, 8), whole.iter().map(|w| w / 2 + w / 4).collect::<Vec<_>>());
}

#[test]
fn an_answer_starts_the_waits_over() {
    let mut l = link();
    l.step(0, 0);
    for _ in 0..4 {
        l.failed(0, u32::MAX);
        l.step(u64::MAX, 0);
    }
    assert_eq!(l.wait_us, 16 * S);
    assert!(l.answered(10));
    assert!(l.open() && !l.asking());
    assert_eq!(l.wait_us, S);
    assert_eq!(l.stats(), Stats { asked: 5, unanswered: 4, opened: 1, ..Stats::default() });
}

#[test]
fn nothing_opens_a_channel_that_was_not_asked_for() {
    let mut l = link();
    assert!(!l.answered(0));
    assert!(!l.open());
    l.step(0, 0);
    assert!(l.answered(0));
    // a second answer does not make the channel younger
    assert!(!l.answered(4 * S));
    assert_eq!(l.step(5 * S, 0), Step::Closed(Closed::Silence));
    assert_eq!(l.stats(), Stats { asked: 1, opened: 1, closed: 1, refused: 2, ..Stats::default() });
}

#[test]
fn a_call_that_is_not_under_way_cannot_fail() {
    let mut l = link();
    l.failed(0, 0);
    assert_eq!(l.step(0, 0), Step::Ask);
    l.answered(0);
    l.failed(0, 0);
    assert!(l.open());
    assert_eq!(l.stats().unanswered, 0);
}

#[test]
fn silence_closes_and_only_something_authentic_breaks_it() {
    let mut l = link();
    l.step(0, 0);
    l.answered(0);
    for t in 1..=20 {
        l.heard(t * S);
        // forged datagrams, as many as anybody likes, neither close it nor keep it open
        l.refused();
        assert_eq!(l.step(t * S, 0), Step::Nothing);
    }
    // a time before the last one heard takes nothing back
    l.heard(3 * S);
    l.refused();
    assert_eq!(l.step(25 * S - 1, 0), Step::Nothing);
    assert_eq!(l.step(25 * S, 0), Step::Closed(Closed::Silence));
    // it asks again in the next step, without a wait
    assert_eq!(l.step(25 * S, 0), Step::Ask);
    // nothing that comes now is heard
    l.heard(26 * S);
    assert!(l.asking());
    assert_eq!(l.stats(), Stats { asked: 2, opened: 1, closed: 1, refused: 21, unanswered: 0 });
}

#[test]
fn an_old_channel_is_given_up_however_lively_it_is() {
    let mut l = link();
    l.step(0, 0);
    l.answered(0);
    for t in 1..3_600 {
        l.heard(t * S);
        assert_eq!(l.step(t * S, 0), Step::Nothing);
    }
    assert_eq!(l.step(3_600 * S, 0), Step::Closed(Closed::Age));
}

#[test]
fn a_limit_of_nought_is_no_limit() {
    let mut l = Link::new(Config { silence_us: 0, renew_after_us: 0, ..cfg() }).unwrap();
    l.step(0, 0);
    l.answered(0);
    assert_eq!(l.step(u64::MAX, 0), Step::Nothing);
}

#[test]
fn no_time_and_no_lot_runs_over() {
    let big = Config { answer_within_us: u64::MAX, first_wait_us: u64::MAX, longest_wait_us: u64::MAX, silence_us: u64::MAX, renew_after_us: u64::MAX };
    let mut l = Link::new(big).unwrap();
    assert_eq!(l.step(u64::MAX - 1, u32::MAX), Step::Ask);
    l.failed(u64::MAX - 1, u32::MAX);
    l.failed(0, u32::MAX);
    assert_eq!(l.step(u64::MAX, u32::MAX), Step::Ask);
    l.stats = Stats { asked: u32::MAX, unanswered: u32::MAX, opened: u32::MAX, closed: u32::MAX, refused: u32::MAX };
    l.answered(0);
    l.refused();
    assert_eq!(l.stats().opened, u32::MAX);
}

#[test]
fn the_watchdog_is_fed_while_every_stage_is_in_time() {
    let mut w = Watch::new([10, 100], 1_000);
    assert!(w.may_feed(1_010));
    w.done(0, 1_010);
    assert!(w.may_feed(1_020));
    assert_eq!(w.late(), None);
    w.done(0, 1_020);
    // the second has had nothing to say for more than its time, however busy the first is
    for t in 1_021..=1_100 {
        w.done(0, t);
        assert!(w.may_feed(t));
    }
    w.done(0, 1_101);
    assert!(!w.may_feed(1_101));
    assert_eq!(w.late(), Some(1));
}

#[test]
fn what_was_late_once_is_not_made_good() {
    let mut w = Watch::new([10, 10], 0);
    w.done(0, 5);
    w.done(1, 11); // its own report, too late, and nobody asked in between
    assert_eq!(w.late(), Some(1));
    w.done(0, 12);
    w.done(1, 12);
    assert!(!w.may_feed(12));
    // the first that was late stays the one named
    assert!(!w.may_feed(1_000));
    assert_eq!(w.late(), Some(1));
}

#[test]
fn a_stage_nobody_has_and_a_clock_that_goes_back_change_nothing() {
    let mut w = Watch::new([10], 100);
    w.done(1, 105);
    w.done(0, 105);
    w.done(0, 50);
    assert!(w.may_feed(115));
    assert!(!w.may_feed(116));
    assert!(Watch::new([], 0).may_feed(u64::MAX));
}

mod with_a_node {
    //! A unit and its node's table, with a channel that is either there or not. No cryptography.
    use super::*;
    use sensor_ingest::{Detail, Ingest, Limits, Observation, Op, Reason, TimeSource, UnitTime, Verdict};
    use sensor_unit::{Firmware, Poll, Unit};

    const KEY: u32 = 7;
    fn time(mono_us: u64) -> UnitTime {
        UnitTime { mono_us, wall_us: None, uncertainty_us: None, source: TimeSource::None }
    }
    fn seen() -> Observation<'static> {
        Observation {
            gain: 1,
            uncertainty_cdb: 200,
            centre_khz: 868_300,
            width_khz: 600,
            window_us: 1_000_000,
            value_cdb: -10_400,
            unit: sensor_ingest::Unit::CentiDbfs,
            detail: Detail::Aggregate { peak_cdb: -7_000, occupancy_pm: 12 },
        }
    }

    #[test]
    fn a_node_that_goes_away_is_found_again_and_every_observation_is_accounted_for() {
        let cfg = Config { answer_within_us: S, first_wait_us: S, longest_wait_us: 8 * S, silence_us: 3 * S, renew_after_us: 120 * S };
        let unit_cfg = sensor_unit::Config { key_ref: KEY, max_record: 320, rate_per_s: 40, burst: 10, heartbeat_period_us: S, health_period_us: 10 * S, bursts_per_record: 1 };
        let mut unit: Unit<64> = Unit::new(unit_cfg, Firmware { version: 1, version_counter: 1, measurement: [1; 32] }, 1, Reason::PowerOn, 0).unwrap();
        let mut node: Ingest<1> = Ingest::new(Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3 * S, max_time_uncertainty_us: 1_000_000 }).unwrap();
        assert!(node.enroll(0, KEY, Some([1; 32]), 0));
        let mut link = Link::new(cfg).unwrap();
        let (mut out, mut taken, mut lots) = ([0u8; 512], 0u64, 1u32);
        // the node is gone from 60 s to 90 s and comes back knowing no channel
        let gone = |t: u64| (60 * S..90 * S).contains(&t);
        let mut node_has_channel = false;
        for t in (0..300 * S).step_by(50_000) {
            lots = lots.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            node_has_channel &= !gone(t);
            match link.step(t, lots) {
                Step::Ask if !gone(t) => {
                    assert!(link.answered(t));
                    node_has_channel = true;
                    unit.link_up();
                }
                Step::Closed(_) => unit.link_down(),
                _ => {}
            }
            assert_eq!(unit.linked(), link.open());
            if t % 100_000 == 0 {
                unit.observe(time(t), &seen());
            }
            while let Poll::Record { len, .. } = unit.poll(time(t), &mut out) {
                if node_has_channel {
                    assert!(matches!(node.on_record(0, &out[..len], t), Verdict::Accepted(_)));
                    taken += 1;
                    link.heard(t); // the node answers
                }
            }
            node.tick(t, |_| {});
        }
        let (l, u) = (link.stats(), unit.stats());
        // once at the start, once after the silence, and by age after that
        assert!(l.closed >= 2 && l.opened == l.closed + 1, "{l:?}");
        // 30 s without a node, waits of 1, 2, 4 and 8 s at most: a few calls and not hundreds
        assert!((3..=8).contains(&l.unanswered), "{l:?}");
        // what the node did not take was sent into the silence, and it says how many
        assert_eq!(u.records_sent, taken + node.stats(0).missing, "{u:?} {:?}", node.stats(0));
        assert_eq!(u.observed, u.observations_sent + u64::from(u.dropped) + unit.buffered() as u64);
        assert!(u.dropped > 0, "a break longer than the buffer drops the oldest");
        assert!(!node.conditions(0).contains(Op::Silent), "heard again");
    }
}
