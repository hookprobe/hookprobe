// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every scene is written here: readings with stated shares, and for the last tests
//! made-up spectra through a detector. No receiver, no recording.

use crate::{slices, Above, Change, Config, NoLonger, Reading, Slice, Stats, Status, Tally, PARTS, PART_US, PERIOD_US};
use steady_detector::{Detector, Event, Span};

const SECOND: u64 = 1_000_000;
const MINUTE: u64 = 60 * SECOND;

/// The alarm slice at 868.6 MHz: 1 %, 36 s in the hour.
const ONE_PERCENT: Slice = Slice { low_hz: 868_600_000, high_hz: 868_700_000, limit_pm: 10 };
/// The alarm slice at 869.25 MHz: 0.1 %, 3.6 s.
const TENTH_PERCENT: Slice = Slice { low_hz: 869_250_000, high_hz: 869_300_000, limit_pm: 1 };
/// The alarm slice at 869.65 MHz: 10 %, 360 s.
const TEN_PERCENT: Slice = Slice { low_hz: 869_650_000, high_hz: 869_700_000, limit_pm: 100 };

fn tally(factor: u16) -> Tally<8> {
    let all: Vec<Slice> = slices().collect();
    Tally::new(Config { factor }, &all).expect("the plan's slices")
}

/// A reading of a span 25 kHz wide in the middle of `slice`.
fn reading(slice: &Slice, start_us: u64, window_us: u32, on_air_pm: u16) -> Reading {
    Reading { boot: 1, start_us, window_us, centre_hz: (slice.low_hz + slice.high_hz) / 2, width_hz: 25_000, on_air_pm: Some(on_air_pm) }
}

fn status(t: &Tally<8>, slice: &Slice) -> Status {
    t.status().find(|s| s.slice == *slice).expect("a slice of the plan")
}

fn feed(t: &mut Tally<8>, r: &Reading) -> Vec<Change> {
    let mut out = Vec::new();
    t.on_reading(r, |c| out.push(c));
    out
}

/// Numbers that look random and are the same on every machine.
pub(crate) struct Lcg(pub(crate) u64);
impl Lcg {
    pub(crate) fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
}

#[test]
fn the_slices_are_the_plan_s_and_an_hour_of_each_limit_is_what_the_source_states() {
    let all: Vec<Slice> = slices().collect();
    // 868.6 a, 869.2 b (social alarms), 869.25 c, 869.3 d, 869.65 e
    assert_eq!(all.iter().map(|s| (s.low_hz / 1_000, s.high_hz / 1_000, s.limit_pm)).collect::<Vec<_>>(), [
        (868_600, 868_700, 10),
        (869_200, 869_250, 1),
        (869_250, 869_300, 1),
        (869_300, 869_400, 10),
        (869_650, 869_700, 100),
    ]);
    assert!([ONE_PERCENT, TENTH_PERCENT, TEN_PERCENT].iter().all(|s| all.contains(s)));
    // every band of the plan with a limit, and no other
    assert_eq!(all.len(), band_plan::BANDS.iter().filter(|b| b.duty_limit_pm.is_some()).count());
    for band in band_plan::BANDS {
        assert_eq!(Slice::of(band).map(|s| (s.low_hz, s.high_hz, s.limit_pm)), band.duty_limit_pm.map(|pm| (band.low_hz, band.high_hz, pm)));
    }
    // the source's examples of each category over one hour: 5 transmissions of 0.72 s,
    // 100 of 360 ms, 100 of 3.6 s
    assert_eq!(TENTH_PERCENT.limit_us(), 5 * 720_000);
    assert_eq!(ONE_PERCENT.limit_us(), 100 * 360_000);
    assert_eq!(TEN_PERCENT.limit_us(), 100 * 3_600_000);
    assert_eq!(Slice { limit_pm: 1_000, ..ONE_PERCENT }.limit_us(), PERIOD_US);
    // the parts kept and one window more are the hour
    assert_eq!((PARTS as u64 + 1) * PART_US, PERIOD_US);
}

#[test]
fn a_span_lies_in_a_slice_as_the_band_table_says_it_does() {
    let mut rng = Lcg(11);
    let (mut inside, mut not) = (0, 0);
    for _ in 0..40_000 {
        let centre_hz = 868_500_000 + rng.next(1_300_000);
        let width_hz = [0, 1, 12_500, 25_000, 50_000, 99_999, 100_000, 100_001, 250_000][rng.next(9) as usize];
        for slice in slices() {
            let by_table = band_plan::containing(centre_hz, width_hz as u64).any(|b| (b.low_hz, b.high_hz) == (slice.low_hz, slice.high_hz));
            assert_eq!(slice.holds(centre_hz, width_hz), by_table, "{centre_hz} {width_hz} {slice:?}");
            if by_table { inside += 1 } else { not += 1 }
        }
    }
    assert!(inside > 2_000 && not > 2_000, "{inside} {not}");
    // the edges themselves, and one hertz over each
    assert!(ONE_PERCENT.holds(868_650_000, 100_000));
    assert!(!ONE_PERCENT.holds(868_650_001, 100_000) && !ONE_PERCENT.holds(868_649_999, 100_000));
    assert!(ONE_PERCENT.holds(868_600_000, 0) && ONE_PERCENT.holds(868_700_000, 0) && !ONE_PERCENT.holds(868_700_001, 0));
}

#[test]
fn a_set_up_that_makes_no_sense_or_could_never_report_is_refused() {
    let cfg = Config { factor: 1 };
    assert!(Tally::<2>::new(cfg, &[ONE_PERCENT, TEN_PERCENT]).is_some());
    assert!(Tally::<2>::new(cfg, &[]).is_none());
    assert!(Tally::<1>::new(cfg, &[ONE_PERCENT, TEN_PERCENT]).is_none());
    assert!(Tally::<2>::new(Config { factor: 0 }, &[ONE_PERCENT]).is_none());
    assert!(Tally::<2>::new(cfg, &[Slice { high_hz: ONE_PERCENT.low_hz, ..ONE_PERCENT }]).is_none());
    assert!(Tally::<2>::new(cfg, &[Slice { limit_pm: 0, ..ONE_PERCENT }]).is_none());
    // a limit of the whole hour can never be passed
    assert!(Tally::<2>::new(cfg, &[Slice { limit_pm: 1_000, ..ONE_PERCENT }]).is_none());
    // two slices that share one hertz, either way round; two that only touch are two
    let next = Slice { low_hz: ONE_PERCENT.high_hz - 1, high_hz: ONE_PERCENT.high_hz + 50_000, limit_pm: 1 };
    assert!(Tally::<2>::new(cfg, &[ONE_PERCENT, next]).is_none() && Tally::<2>::new(cfg, &[next, ONE_PERCENT]).is_none());
    let touching = Slice { low_hz: ONE_PERCENT.high_hz, ..next };
    assert!(Tally::<2>::new(cfg, &[ONE_PERCENT, touching]).is_some() && Tally::<2>::new(cfg, &[touching, ONE_PERCENT]).is_some());
    // 10 % is 360 s: nine times that fits in the 59 minutes kept, ten times does not;
    // 983 per mille is 3538.8 s, one times which just fits, and 984 is over
    assert!(Tally::<2>::new(Config { factor: 9 }, &[TEN_PERCENT]).is_some());
    assert!(Tally::<2>::new(Config { factor: 10 }, &[TEN_PERCENT]).is_none());
    assert!(Tally::<2>::new(cfg, &[Slice { limit_pm: 983, ..ONE_PERCENT }]).is_some());
    assert!(Tally::<2>::new(cfg, &[Slice { limit_pm: 984, ..ONE_PERCENT }]).is_none());
    assert_eq!(tally(3).config(), Config { factor: 3 });
}

#[test]
fn something_held_on_air_is_reported_once_and_let_go_an_hour_after_it_stops() {
    let mut t = tally(2);
    let mut changes = Vec::new();
    // ten minutes of windows of 400 ms, on air throughout
    for n in 0..1_500u64 {
        for c in feed(&mut t, &reading(&ONE_PERCENT, n * 400_000, 400_000, 1_000)) {
            changes.push((n, c));
        }
    }
    // twice 36 s is passed by the 181st window, which began at 72.0 s
    let above = Above { slice: ONE_PERCENT, boot: 1, on_air_us: 72_400_000, limit_us: 36 * SECOND, from_us: 0, until_us: 72_400_000 };
    assert_eq!(changes, [(180, Change::Above(above))]);
    assert_eq!(status(&t, &ONE_PERCENT), Status {
        slice: ONE_PERCENT,
        boot: Some(1),
        on_air_us: 600 * SECOND,
        limit_us: 36 * SECOND,
        from_us: 0,
        last_end_us: Some(600 * SECOND),
        above_since_us: Some(0),
    });
    // every other slice is untouched
    assert!(t.status().filter(|s| s.slice != ONE_PERCENT).all(|s| s.on_air_us == 0 && s.boot.is_none() && s.above_since_us.is_none()));

    // then nothing. Ten parts of 60 s each are let go one by one from minute 59 on, and
    // the last of them, with it the sum, at minute 68
    let mut said = Vec::new();
    for minute in 10..=75u64 {
        t.on_time(1, minute * MINUTE, |c| said.push((minute, c)));
        let kept = 10u64.saturating_sub(minute.saturating_sub(58));
        assert_eq!(status(&t, &ONE_PERCENT).on_air_us, kept * 60 * SECOND, "minute {minute}");
    }
    let gone = NoLonger { slice: ONE_PERCENT, boot: 1, on_air_us: 0, at_us: 68 * MINUTE, restarted: false };
    assert_eq!(said, [(68, Change::NoLonger(gone))]);
    assert_eq!(t.stats(), Stats { readings: 1_500, above: 1, no_longer: 1, ..Stats::default() });
}

#[test]
fn the_sum_must_fall_to_one_device_s_limit_before_it_is_let_go() {
    // factor 3 over 36 s: above at more than 108 s, let go at 36 s or less
    let mut t = tally(3);
    let mut said = Vec::new();
    // two minutes on air in minute 0 and 1, then 30 s in each of minutes 30 and 31
    for n in 0..120u64 {
        t.on_reading(&reading(&ONE_PERCENT, n * SECOND, SECOND as u32, 1_000), |c| said.push((n, c)));
    }
    for n in 0..30u64 {
        t.on_reading(&reading(&ONE_PERCENT, 30 * MINUTE + n * SECOND, SECOND as u32, 1_000), |c| said.push((n, c)));
    }
    for n in 0..30u64 {
        t.on_reading(&reading(&ONE_PERCENT, 31 * MINUTE + n * SECOND, SECOND as u32, 200), |c| said.push((n, c)));
    }
    assert_eq!(said.len(), 1);
    assert!(matches!(said[0], (108, Change::Above(a)) if a.on_air_us == 109 * SECOND));
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, (120 + 30 + 6) * SECOND);
    // minute 0 goes at minute 59 (96 s left), minute 1 at minute 60: 36 s left, which is
    // the limit and no longer above it
    let mut said = Vec::new();
    for minute in 32..=62u64 {
        t.on_time(1, minute * MINUTE, |c| said.push((minute, c)));
    }
    assert_eq!(said.len(), 1);
    assert!(matches!(said[0], (60, Change::NoLonger(n)) if n.on_air_us == 36 * SECOND && !n.restarted && n.at_us == 60 * MINUTE));
    // 36 s on air is not above three times 36 s: nothing is said again
    assert_eq!(t.stats().above, 1);
    // one microsecond more than the limit would have kept it
    let mut t = tally(3);
    for n in 0..120u64 {
        t.on_reading(&reading(&ONE_PERCENT, n * SECOND, SECOND as u32, 1_000), |_| {});
    }
    t.on_reading(&reading(&ONE_PERCENT, 30 * MINUTE, 36_000_001, 1_000), |_| {});
    let mut said = 0;
    for minute in 32..=62u64 {
        t.on_time(1, minute * MINUTE, |_| said += 1);
    }
    assert_eq!((said, status(&t, &ONE_PERCENT).on_air_us, status(&t, &ONE_PERCENT).above_since_us), (0, 36_000_001, Some(0)));
}

#[test]
fn a_device_that_keeps_its_limit_is_never_reported_and_one_at_twice_it_is() {
    // the source's own example of 1 %: 100 transmissions of 360 ms in an hour, here one
    // every 36 s, each in a window of 400 ms, for three hours
    let mut t = tally(1);
    let mut said = 0;
    for n in 0..300u64 {
        t.on_reading(&reading(&ONE_PERCENT, n * 36 * SECOND, 400_000, 900), |_| said += 1);
        assert!(status(&t, &ONE_PERCENT).on_air_us <= ONE_PERCENT.limit_us());
    }
    assert_eq!(said, 0);
    // the 59 parts kept at the end hold 98 of them
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 98 * 360_000);

    // the same transmission every 18 s
    let mut t = tally(1);
    let mut said = Vec::new();
    for n in 0..600u64 {
        t.on_reading(&reading(&ONE_PERCENT, n * 18 * SECOND, 400_000, 900), |c| said.push((n, c)));
    }
    assert_eq!(said.len(), 1);
    // the 101st makes it 36.36 s
    assert!(matches!(said[0], (100, Change::Above(a)) if a.on_air_us == 101 * 360_000 && a.from_us == 0 && a.until_us == 1_800 * SECOND + 400_000));
}

#[test]
fn the_hour_is_never_passed_even_by_windows_as_long_as_a_part() {
    let mut t = tally(1);
    let mut said = Vec::new();
    for n in 0..180u64 {
        t.on_reading(&reading(&TEN_PERCENT, n * MINUTE, MINUTE as u32, 1_000), |c| said.push(c));
        let s = status(&t, &TEN_PERCENT);
        assert!(s.last_end_us.unwrap() - s.from_us <= PERIOD_US);
        assert!(s.on_air_us <= s.last_end_us.unwrap() - s.from_us);
    }
    // more than 360 s with the seventh window
    assert_eq!(said, [Change::Above(Above { slice: TEN_PERCENT, boot: 1, on_air_us: 420 * SECOND, limit_us: 360 * SECOND, from_us: 0, until_us: 420 * SECOND })]);
    let s = status(&t, &TEN_PERCENT);
    assert_eq!((s.on_air_us, s.from_us, s.last_end_us), (59 * 60 * SECOND, 121 * MINUTE, Some(180 * MINUTE)));
    assert_eq!(s.last_end_us.unwrap() - s.from_us, PERIOD_US - MINUTE);
    // the clock jumps by far more than the parts kept: every one of them is let go
    let mut said = Vec::new();
    t.on_time(1, 500 * MINUTE, |c| said.push(c));
    assert_eq!(said, [Change::NoLonger(NoLonger { slice: TEN_PERCENT, boot: 1, on_air_us: 0, at_us: 500 * MINUTE, restarted: false })]);
    assert_eq!((status(&t, &TEN_PERCENT).on_air_us, status(&t, &TEN_PERCENT).from_us), (0, 442 * MINUTE));
    // a window that begins in the last microsecond of a part ends a whole part later:
    // that is the hour to the microsecond, and still not more
    let mut t = tally(1);
    for n in 0..120u64 {
        t.on_reading(&reading(&TEN_PERCENT, n * MINUTE + MINUTE - 1, MINUTE as u32, 1_000), |_| {});
    }
    let s = status(&t, &TEN_PERCENT);
    assert_eq!((s.from_us, s.last_end_us), (61 * MINUTE, Some(121 * MINUTE - 1)));
    assert_eq!(s.on_air_us, 59 * 60 * SECOND);
}

#[test]
fn two_spans_of_one_window_count_once_by_the_larger() {
    let mut t = tally(1);
    let wide = |pm| Reading { centre_hz: 868_620_000, ..reading(&ONE_PERCENT, 5 * SECOND, 400_000, pm) };
    let narrow = |pm| Reading { centre_hz: 868_680_000, width_hz: 12_500, ..reading(&ONE_PERCENT, 5 * SECOND, 400_000, pm) };
    feed(&mut t, &wide(300));
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 120_000);
    feed(&mut t, &narrow(700));
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 280_000);
    feed(&mut t, &wide(500));
    feed(&mut t, &narrow(700));
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 280_000);
    // one of them stated over a longer window: the larger time, and the later end
    feed(&mut t, &Reading { window_us: 800_000, ..wide(500) });
    assert_eq!((status(&t, &ONE_PERCENT).on_air_us, status(&t, &ONE_PERCENT).last_end_us), (400_000, Some(5_800_000)));
    feed(&mut t, &wide(1_000));
    assert_eq!((status(&t, &ONE_PERCENT).on_air_us, status(&t, &ONE_PERCENT).last_end_us), (400_000, Some(5_800_000)));
    // the next window adds its own
    feed(&mut t, &Reading { start_us: 5_800_000, ..wide(250) });
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 500_000);
    // a share is cut to a whole microsecond: 1 per mille of 1,999 µs is 1 µs
    feed(&mut t, &Reading { start_us: 7 * SECOND, window_us: 1_999, ..wide(1) });
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 500_001);
    assert_eq!(t.stats(), Stats { readings: 8, ..Stats::default() });
}

#[test]
fn readings_that_cannot_be_counted_are_counted_apart_and_change_nothing() {
    let mut t = tally(1);
    let at = |start_us| reading(&ONE_PERCENT, start_us, 400_000, 1_000);
    feed(&mut t, &Reading { boot: 4, ..at(10 * SECOND) });
    let before = status(&t, &ONE_PERCENT);
    assert_eq!((before.on_air_us, before.last_end_us, before.boot), (400_000, Some(10_400_000), Some(4)));
    let unchanged = |t: &Tally<8>| assert_eq!(status(t, &ONE_PERCENT), before);

    // in no slice: beside all of them, and over an edge by one hertz
    feed(&mut t, &Reading { boot: 4, centre_hz: 868_300_000, ..at(11 * SECOND) });
    feed(&mut t, &Reading { boot: 4, centre_hz: 868_687_501, ..at(11 * SECOND) });
    assert_eq!(t.stats().outside, 2);
    // a window of no length, one a microsecond longer than a part, a share over the whole
    feed(&mut t, &Reading { boot: 4, window_us: 0, ..at(11 * SECOND) });
    feed(&mut t, &Reading { boot: 4, window_us: PART_US as u32 + 1, ..at(11 * SECOND) });
    feed(&mut t, &Reading { boot: 4, on_air_pm: Some(1_001), ..at(11 * SECOND) });
    assert_eq!(t.stats().refused, 3);
    // such a reading from a later boot does not start the count again
    feed(&mut t, &Reading { boot: 5, window_us: 0, ..at(0) });
    assert_eq!((t.stats().refused, t.stats().restarts), (4, 0));
    // an older boot; a window that began before the last one ended, by a microsecond
    feed(&mut t, &Reading { boot: 3, ..at(11 * SECOND) });
    feed(&mut t, &Reading { boot: 4, ..at(10_399_999) });
    feed(&mut t, &Reading { boot: 4, ..at(9 * SECOND) });
    assert_eq!(t.stats().out_of_order, 3);
    unchanged(&t);
    // a reading without a share tells the time and nothing else: of a counted window,
    // and of the next, which a reading with a share can still be counted for
    feed(&mut t, &Reading { boot: 4, on_air_pm: None, ..at(10 * SECOND) });
    feed(&mut t, &Reading { boot: 4, on_air_pm: None, ..at(10_400_000) });
    assert_eq!(t.stats().not_measured, 2);
    unchanged(&t);
    // inside a counted window it is out of order like any other
    feed(&mut t, &Reading { boot: 4, on_air_pm: None, ..at(10_200_000) });
    assert_eq!((t.stats().not_measured, t.stats().out_of_order), (2, 4));
    unchanged(&t);
    // the window that begins as the last one ends is the next one
    feed(&mut t, &Reading { boot: 4, ..at(10_400_000) });
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 800_000);
    // a full window and a full share are taken; that is more than 36 s, and is said
    let said = feed(&mut t, &Reading { boot: 4, window_us: PART_US as u32, ..at(20 * SECOND) });
    assert!(matches!(said[..], [Change::Above(a)] if a.boot == 4 && a.on_air_us == 60_800_000 && a.until_us == 80 * SECOND));
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 60_800_000);

    // the clock has moved on by itself: a window from before the parts kept is too old,
    // one from the oldest part kept is counted in it
    let mut said = Vec::new();
    t.on_time(4, 100 * MINUTE, |c| said.push(c));
    assert_eq!(said, [Change::NoLonger(NoLonger { slice: ONE_PERCENT, boot: 4, on_air_us: 0, at_us: 100 * MINUTE, restarted: false })]);
    assert_eq!((status(&t, &ONE_PERCENT).on_air_us, status(&t, &ONE_PERCENT).from_us), (0, 42 * MINUTE));
    feed(&mut t, &Reading { boot: 4, ..at(42 * MINUTE - 1) });
    assert_eq!((t.stats().too_old, status(&t, &ONE_PERCENT).on_air_us), (1, 0));
    feed(&mut t, &Reading { boot: 4, ..at(42 * MINUTE) });
    assert_eq!((t.stats().too_old, status(&t, &ONE_PERCENT).on_air_us), (1, 400_000));
    // and is let go with that part, a minute later
    t.on_time(4, 101 * MINUTE - 1, |_| {});
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 400_000);
    t.on_time(4, 101 * MINUTE, |_| {});
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 0);
    assert_eq!(t.stats(), Stats { readings: 17, outside: 2, refused: 4, out_of_order: 4, too_old: 1, not_measured: 2, above: 1, no_longer: 1, ..Stats::default() });
}

#[test]
fn a_unit_that_starts_again_starts_the_count_again_and_what_was_said_is_withdrawn() {
    let mut t = tally(1);
    let mut said = Vec::new();
    for n in 0..100u64 {
        t.on_reading(&reading(&ONE_PERCENT, 500 * MINUTE + n * SECOND, SECOND as u32, 1_000), |c| said.push(c));
        t.on_reading(&reading(&TEN_PERCENT, 500 * MINUTE + n * SECOND, SECOND as u32, 1_000), |c| said.push(c));
    }
    assert_eq!(said.len(), 1);
    // the unit had been up for hours: the stretch begins 58 parts before the newest
    assert!(matches!(said[0], Change::Above(a) if a.slice == ONE_PERCENT && a.on_air_us == 37 * SECOND && a.from_us == 442 * MINUTE && a.until_us == 500 * MINUTE + 37 * SECOND));
    assert_eq!(status(&t, &ONE_PERCENT).above_since_us, Some(442 * MINUTE));

    // boot 2, its clock near zero again. Only the slice a reading came for starts again.
    let first = Reading { boot: 2, ..reading(&ONE_PERCENT, 3 * SECOND, SECOND as u32, 500) };
    let withdrawn = NoLonger { slice: ONE_PERCENT, boot: 2, on_air_us: 0, at_us: 3 * SECOND, restarted: true };
    assert_eq!(feed(&mut t, &first), [Change::NoLonger(withdrawn)]);
    let s = status(&t, &ONE_PERCENT);
    assert_eq!((s.boot, s.on_air_us, s.from_us, s.last_end_us, s.above_since_us), (Some(2), 500_000, 0, Some(4 * SECOND), None));
    assert_eq!((status(&t, &TEN_PERCENT).boot, status(&t, &TEN_PERCENT).on_air_us), (Some(1), 100 * SECOND));
    // the old boot's clock says nothing to the new count, and the new boot's nothing to the old
    t.on_time(1, 600 * MINUTE, |_| panic!("nothing of boot 1 was above"));
    assert_eq!((status(&t, &ONE_PERCENT).on_air_us, status(&t, &TEN_PERCENT).on_air_us), (500_000, 0));
    // a late reading of boot 1 is not counted into boot 2
    assert_eq!(feed(&mut t, &reading(&ONE_PERCENT, 502 * MINUTE, SECOND as u32, 1_000)), []);
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 500_000);
    // a restart of a slice nothing was said of says nothing
    assert_eq!(feed(&mut t, &Reading { boot: 2, ..reading(&TEN_PERCENT, 4 * SECOND, SECOND as u32, 1_000) }), []);
    assert_eq!(t.stats(), Stats { readings: 203, out_of_order: 1, restarts: 2, above: 1, no_longer: 1, ..Stats::default() });
    // in the new boot the count comes to the limit by itself
    let mut said = Vec::new();
    for n in 0..40u64 {
        t.on_reading(&Reading { boot: 2, ..reading(&ONE_PERCENT, 10 * SECOND + n * SECOND, SECOND as u32, 1_000) }, |c| said.push(c));
    }
    assert!(matches!(said[..], [Change::Above(a)] if a.boot == 2 && a.on_air_us == 36_500_000 && a.until_us == 46 * SECOND));
}

/// One window of a made-up scene: when it began, how long it was, and what was on air.
struct Window {
    start_us: u64,
    window_us: u32,
    /// The true time on air in the slice: at least every share reported for it.
    on_air_us: u64,
}

#[test]
fn the_sum_is_never_above_what_was_on_air_in_that_stretch_whatever_is_lost() {
    let mut rng = Lcg(2027);
    let (mut fired, mut lost, mut checked) = (0u32, 0u32, 0u64);
    for scene in 0..24u64 {
        let window_us = [100_000u32, 400_000, 1_000_000, 7_300_000, 60_000_000][(scene % 5) as usize];
        let factor = 1 + (scene % 3) as u16;
        let slice = [ONE_PERCENT, TENTH_PERCENT, TEN_PERCENT][(scene / 5 % 3) as usize];
        let mut t = tally(factor);
        // at most 9,000 windows a scene, or three hours
        let count = (3 * 3_600 * SECOND / window_us as u64).min(9_000);
        let mut truth: Vec<Window> = Vec::with_capacity(count as usize);
        let (mut now, mut busy_until) = (rng.next(5 * MINUTE), 0u64);
        for _ in 0..count {
            // a pause between windows now and then, and a stretch with much on air now and then
            if rng.next(50) == 0 {
                now += rng.next(3 * MINUTE);
            }
            if rng.next(400) == 0 {
                busy_until = now + rng.next(20 * MINUTE);
            }
            let share = |rng: &mut Lcg| if now < busy_until { 500 + rng.next(501) } else if rng.next(20) == 0 { rng.next(300) } else { 0 };
            let (a, b) = (share(&mut rng), share(&mut rng));
            truth.push(Window { start_us: now, window_us, on_air_us: window_us as u64 * a.max(b) / 1_000 });
            for (pm, centre) in [(a, slice.low_hz + 15_000), (b, slice.high_hz - 15_000)] {
                // nothing on air is no span; one record in eight never arrives
                if pm == 0 {
                    continue;
                }
                if rng.next(8) == 0 {
                    lost += 1;
                    continue;
                }
                let r = Reading { boot: 1, start_us: now, window_us, centre_hz: centre, width_hz: 25_000, on_air_pm: Some(pm as u16) };
                let mut said = Vec::new();
                t.on_reading(&r, |c| said.push(c));
                for c in said {
                    let Change::Above(a) = c else { continue };
                    fired += 1;
                    assert!(a.until_us - a.from_us <= PERIOD_US, "scene {scene}: {a:?}");
                    assert!(a.on_air_us > a.limit_us * factor as u64);
                    let was: u64 = truth.iter().filter(|w| w.start_us >= a.from_us && w.start_us + w.window_us as u64 <= a.until_us).map(|w| w.on_air_us).sum();
                    assert!(a.on_air_us <= was, "scene {scene}: {a:?} but {was} was on air");
                }
            }
            // the clock is told between windows too, and the sum is held against the truth
            if rng.next(6) == 0 {
                t.on_time(1, now + rng.next(window_us as u64), |_| {});
            }
            if rng.next(40) == 0 {
                let s = status(&t, &slice);
                let until = s.last_end_us.unwrap_or(0);
                let was: u64 = truth.iter().filter(|w| w.start_us >= s.from_us && w.start_us + w.window_us as u64 <= until).map(|w| w.on_air_us).sum();
                assert!(s.on_air_us <= was && until.saturating_sub(s.from_us) <= PERIOD_US, "scene {scene}: {s:?} but {was}");
                checked += 1;
            }
            now += window_us as u64;
        }
        assert_eq!(t.stats().out_of_order + t.stats().refused + t.stats().too_old + t.stats().outside, 0);
    }
    assert!(fired >= 20 && lost > 1_000 && checked > 1_000, "{fired} {lost} {checked}");
}

#[test]
fn a_span_becomes_a_reading_unless_its_ends_are_not_known() {
    let span = Span { window_start_us: 7_200_000, centre_hz: 868_650_000, width_hz: 25_000, level_db10: 204, duty_pct: Some(37), clipped: false, windows: 4, starts: 2, period_us: None };
    let r = Reading::of_span(9, &span, 400_000).unwrap();
    assert_eq!(r, Reading { boot: 9, start_us: 7_200_000, window_us: 400_000, centre_hz: 868_650_000, width_hz: 25_000, on_air_pm: Some(370) });
    assert_eq!(Reading::of_span(9, &Span { duty_pct: None, ..span }, 400_000).unwrap().on_air_pm, None);
    assert_eq!(Reading::of_span(9, &Span { duty_pct: Some(100), ..span }, 400_000).unwrap().on_air_pm, Some(1_000));
    // a share no window can have is the whole window and not more
    assert_eq!(Reading::of_span(9, &Span { duty_pct: Some(250), ..span }, 400_000).unwrap().on_air_pm, Some(1_000));
    assert_eq!(Reading::of_span(9, &Span { clipped: true, ..span }, 400_000), None);
}

#[test]
fn a_band_aggregate_in_whole_kilohertz_is_a_reading_of_its_slice() {
    for slice in slices() {
        // the plan's slices are whole kilohertz, so a record in kilohertz loses nothing
        let width_hz = slice.high_hz - slice.low_hz;
        assert_eq!((slice.low_hz % 1_000, width_hz % 2_000), (0, 0));
        let r = Reading::of_aggregate(3, 800_000, 400_000, ((slice.low_hz + width_hz / 2) / 1_000) as u32, (width_hz / 1_000) as u32, 125);
        assert_eq!(r, Reading { boot: 3, start_us: 800_000, window_us: 400_000, centre_hz: slice.low_hz + width_hz / 2, width_hz: width_hz as u32, on_air_pm: Some(125) });
        assert_eq!(slices().filter(|s| s.holds(r.centre_hz, r.width_hz)).collect::<Vec<_>>(), [slice]);
        let mut t = tally(1);
        feed(&mut t, &r);
        assert_eq!(status(&t, &slice).on_air_us, 50_000);
    }
    // a width past what 32 bits of hertz hold is as wide as they hold, and in no slice
    assert_eq!(Reading::of_aggregate(1, 0, 1, 868_650, u32::MAX, 0).width_hz, u32::MAX);
}

/// 64 bins of 12.5 kHz from 868.4 MHz, a spectrum every 400 µs, 1,000 to the window.
const BINS: usize = 64;
const BIN_HZ: u32 = 12_500;
const FIRST_HZ: u64 = 868_400_000;
const FRAME_US: u32 = 400;
const WINDOW_FRAMES: u64 = 1_000;
const WINDOW_US: u32 = 400_000;

fn bin(hz: u64) -> usize {
    ((hz - FIRST_HZ) / BIN_HZ as u64) as usize
}

/// `windows` windows of noise at 40 dB ± 2 with `add(frame, bin)` tenths of a decibel on
/// top, through a detector in its narrow set-up; every span it measures goes to a tally.
fn through_a_detector(windows: u64, factor: u16, add: impl Fn(u64, usize) -> i16) -> (Tally<8>, Vec<(u64, Change)>, Vec<Span>) {
    let cfg = steady_detector::Config::narrow(FIRST_HZ + BIN_HZ as u64 / 2, BIN_HZ, FRAME_US);
    assert_eq!(cfg.window_frames as u64 * FRAME_US as u64, WINDOW_US as u64);
    let mut det = Detector::<BINS, 8>::new(cfg).unwrap();
    let mut t = tally(factor);
    let (mut rng, mut said, mut spans) = (Lcg(7), Vec::new(), Vec::new());
    let mut frame = [0i16; BINS];
    for n in 0..windows * WINDOW_FRAMES {
        for (at, level) in frame.iter_mut().enumerate() {
            *level = 380 + rng.next(41) as i16 + add(n, at);
        }
        let mut measured = Vec::new();
        det.push_frame(n * FRAME_US as u64, &frame, |e| {
            if let Event::Span(s) = e {
                measured.push(s)
            }
        })
        .unwrap();
        for s in measured {
            spans.push(s);
            let r = Reading::of_span(1, &s, WINDOW_US).expect("a span inside what the detector watches");
            t.on_reading(&r, |c| said.push((n / WINDOW_FRAMES, c)));
        }
    }
    (t, said, spans)
}

#[test]
fn a_carrier_held_in_an_alarm_slice_comes_through_a_detector_to_the_limit() {
    // 25 kHz wide on 868.65 MHz, 20 dB over the noise; and one as strong on 868.3 MHz,
    // in the general part of the band, which states no limit of this kind
    let held = |_: u64, at: usize| if (bin(868_637_500)..=bin(868_650_000)).contains(&at) || (bin(868_287_500 + 200_000)..=bin(868_300_000 + 200_000)).contains(&at) { 200 } else { 0 };
    let (t, said, spans) = through_a_detector(100, 1, held);
    assert_eq!(spans.len(), 200);
    assert!(spans.iter().all(|s| s.width_hz == 25_000 && [868_650_000, 868_500_000].contains(&s.centre_hz)), "{:?}", &spans[..2]);
    // the first window gives no share; from the second each is 0.4 s, and the 91st of
    // those, in window 91, makes more than 36 s
    let above = Above { slice: ONE_PERCENT, boot: 1, on_air_us: 36_400_000, limit_us: 36 * SECOND, from_us: 0, until_us: 36_800_000 };
    assert_eq!(said, [(91, Change::Above(above))]);
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 99 * 400_000);
    assert_eq!(t.stats(), Stats { readings: 200, outside: 100, not_measured: 1, above: 1, ..Stats::default() });
}

#[test]
fn short_transmissions_far_apart_are_not_measured_by_this_detector_and_count_as_nothing() {
    // 160 ms on air once every five windows, in the same place: 8 % of the time, eight
    // times the slice's limit. The detector gives a share only for a span it already
    // followed from the window before, so each of these is new to it and has none.
    let sparse = |n: u64, at: usize| if (bin(868_637_500)..=bin(868_650_000)).contains(&at) && (n / WINDOW_FRAMES).is_multiple_of(5) && n % WINDOW_FRAMES < 400 { 200 } else { 0 };
    let (t, said, spans) = through_a_detector(60, 1, sparse);
    assert_eq!(spans.len(), 12);
    assert!(spans.iter().all(|s| s.duty_pct.is_none()));
    assert_eq!(said, []);
    assert_eq!(status(&t, &ONE_PERCENT).on_air_us, 0);
    assert_eq!(t.stats(), Stats { readings: 12, not_measured: 12, ..Stats::default() });
}
