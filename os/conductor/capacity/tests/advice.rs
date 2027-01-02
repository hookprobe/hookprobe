// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Every rule at its marks, what is not known, the line through the last readings, and random series.
use capacity::*;

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
const T: u64 = 1_800_000_000;

fn now(at_s: u64) -> Now {
    Now { at_s, clock_set: true }
}
fn r(at_s: u64, value: u64) -> Reading {
    Reading { at_s, value }
}
/// A ceiling of 1,000; look from 800, more room from 900; ten minutes; a reading at most five minutes old; three readings.
fn lim() -> LevelLimits {
    LevelLimits::new(Some(1000), 800, 900, 600, 300, 3).unwrap()
}
/// Three readings over the last ten minutes.
fn three(a: u64, b: u64, c: u64) -> [Reading; 3] {
    [r(T - 600, a), r(T - 300, b), r(T, c)]
}
fn level(series: &[Reading]) -> Finding {
    judge_level(now(T), series, &lim())
}

#[test]
fn what_is_not_known_is_hold_and_never_zero() {
    let low = three(1, 1, 1);
    assert_eq!(level(&low).rule, Rule::Within);

    // No reading at all is not a level of 0.
    let f = level(&[]);
    assert_eq!((f.advice, f.rule, f.read.latest), (Advice::Hold, Rule::Missing, None));

    let f = judge_level(Now { at_s: T, clock_set: false }, &low, &lim());
    assert_eq!((f.advice, f.rule), (Advice::Hold, Rule::ClockNotSet));

    assert_eq!(level(&[r(T - 300, 1), r(T - 301, 1), r(T, 1)]).rule, Rule::OutOfOrder);
    assert_eq!(level(&[r(T, 1), r(T, 1), r(T, 1)]).rule, Rule::Within, "two readings of one second are in order");

    assert_eq!(level(&[r(T + AHEAD_OK_S, 1)]).rule, Rule::Within);
    assert_eq!(level(&[r(T + AHEAD_OK_S + 1, 1)]).rule, Rule::TimeAhead);

    assert_eq!(level(&[r(T - 300, 1)]).rule, Rule::Within);
    assert_eq!(level(&[r(T - 301, 999)]).rule, Rule::TooOld, "an old reading over the limit says nothing about now");

    for full in [None, Some(0)] {
        let l = LevelLimits::new(full, 800, 900, 600, 300, 3).unwrap();
        let f = judge_level(now(T), &three(999, 999, 999), &l);
        assert_eq!((f.advice, f.rule), (Advice::Hold, Rule::NoLimit));
    }

    for rule in [Rule::Missing, Rule::TooOld, Rule::ClockNotSet, Rule::TimeAhead, Rule::OutOfOrder, Rule::NoLimit, Rule::TooFew] {
        assert!(rule.not_known() && rule.name().starts_with("not known"), "{rule:?}");
    }
    for rule in [Rule::Within, Rule::HighOnce, Rule::Near, Rule::Trend, Rule::Rising, Rule::Over, Rule::Fast] {
        assert!(!rule.not_known() && !rule.name().starts_with("not known"), "{rule:?}");
    }
}

#[test]
fn a_level_at_its_marks() {
    let cases = [
        (three(799, 799, 799), Advice::Hold, Rule::Within),
        (three(800, 800, 800), Advice::Look, Rule::Near),
        (three(899, 899, 899), Advice::Look, Rule::Near),
        (three(900, 900, 900), Advice::MoreRoom, Rule::Over),
        (three(1000, 2000, 1000), Advice::MoreRoom, Rule::Over),
        // The lowest reading of the time decides whether it lasted.
        (three(950, 850, 950), Advice::Look, Rule::Near),
        (three(950, 100, 950), Advice::Look, Rule::HighOnce),
        (three(100, 100, 950), Advice::Look, Rule::HighOnce),
        (three(100, 100, 800), Advice::Look, Rule::HighOnce),
        (three(950, 950, 799), Advice::Hold, Rule::Within),
    ];
    for (series, advice, rule) in cases {
        let f = level(&series);
        assert_eq!((f.advice, f.rule), (advice, rule), "{series:?}");
        assert_eq!((f.read.count, f.read.span_s, f.read.latest), (3, 600, Some(series[2])));
        assert_eq!(f.read.low, series.iter().map(|x| x.value).min().unwrap());
        assert_eq!(f, level(&series), "the same figures give the same answer");
    }
}

#[test]
fn more_room_only_when_it_lasted() {
    // Over the mark, and all three readings within ten seconds: that is one moment, not ten minutes.
    let f = level(&[r(T - 10, 950), r(T - 5, 950), r(T, 950)]);
    assert_eq!((f.advice, f.rule, f.read.span_s), (Advice::Look, Rule::HighOnce, 10));
    // Half of the time is the least: 300 of 600 seconds.
    assert_eq!(level(&[r(T - 300, 950), r(T - 150, 950), r(T, 950)]).rule, Rule::Over);
    assert_eq!(level(&[r(T - 299, 950), r(T - 150, 950), r(T, 950)]).rule, Rule::HighOnce);
    // Two readings where three are asked for.
    let f = level(&[r(T - 600, 950), r(T, 950)]);
    assert_eq!((f.rule, f.read.count), (Rule::HighOnce, 2));
    // Readings from before the ten minutes do not count, however high.
    let f = level(&[r(T - 900, 950), r(T - 601, 950), r(T - 300, 950), r(T, 950)]);
    assert_eq!((f.rule, f.read.count, f.read.span_s), (Rule::HighOnce, 2, 300));
    let f = level(&[r(T - 900, 100), r(T - 600, 950), r(T - 300, 950), r(T, 950)]);
    assert_eq!((f.rule, f.read.count, f.read.low), (Rule::Over, 3, 950));
}

#[test]
fn limits_that_make_no_sense_are_refused() {
    assert!(LevelLimits::new(Some(1), 1, 1000, 1, 1, 2).is_some());
    assert!(LevelLimits::new(Some(1), 500, 500, 1, 1, 2).is_some());
    for (look, more, sustain, age, min) in [(0, 900, 600, 300, 3), (901, 900, 600, 300, 3), (800, 1001, 600, 300, 3), (800, 900, 0, 300, 3), (800, 900, 600, 0, 3), (800, 900, 600, 300, 1)] {
        assert!(LevelLimits::new(Some(1000), look, more, sustain, age, min).is_none(), "{look} {more} {sustain} {age} {min}");
    }
    assert!(lim().with_trend(1, 1).is_some());
    assert!(lim().with_trend(0, 1).is_none() && lim().with_trend(1, 0).is_none());

    assert!(CounterLimits::new(1, 1, 1, 1, 1).is_some());
    for (look, more, window, span, age) in [(0, 9, 60, 30, 60), (10, 9, 60, 30, 60), (1, 9, 0, 30, 60), (1, 9, 60, 0, 60), (1, 9, 60, 61, 60), (1, 9, 60, 30, 0)] {
        assert!(CounterLimits::new(look, more, window, span, age).is_none(), "{look} {more} {window} {span} {age}");
    }
}

/// One reading an hour for `days`, ending at `T`: `start + per_hour * hour`, plus `wobble(hour)`.
fn hourly(days: u64, start: i64, per_hour: i64, wobble: impl Fn(u64) -> i64) -> Vec<Reading> {
    let hours = days * 24;
    (0..=hours).map(|h| r(T - (hours - h) * HOUR, (start + per_hour * h as i64 + wobble(h)) as u64)).collect()
}
/// A ceiling of 10,000 that is far away, so that only the line can speak: two weeks of readings, thirty days ahead.
fn trend(horizon_days: u64) -> LevelLimits {
    LevelLimits::new(Some(10_000), 800, 900, 6 * HOUR as u32, 2 * HOUR as u32, 3).unwrap().with_trend(14 * DAY as u32, (horizon_days * DAY) as u32).unwrap()
}

#[test]
fn the_line_through_two_weeks() {
    // 1,000 at the start and 10 more every hour: 4,360 now, and 10,000 in 564 hours (23.5 days).
    let series = hourly(14, 1000, 10, |_| 0);
    assert_eq!(series.last().unwrap().value, 4360);
    let f = judge_level(now(T), &series, &trend(30));
    assert_eq!((f.advice, f.rule), (Advice::Look, Rule::Trend));
    let in_s = f.read.full_in_s.unwrap();
    assert!(in_s.abs_diff(564 * HOUR) <= 60, "{in_s}");

    // The same line with a horizon of twenty days: known, and no reason to look yet.
    let f = judge_level(now(T), &series, &trend(20));
    assert_eq!((f.advice, f.rule, f.read.full_in_s), (Advice::Hold, Rule::Within, Some(in_s)));
    // The horizon is met exactly.
    let exact = LevelLimits::new(Some(10_000), 800, 900, 6 * HOUR as u32, 2 * HOUR as u32, 3).unwrap();
    assert_eq!(judge_level(now(T), &series, &exact.with_trend(14 * DAY as u32, in_s as u32).unwrap()).rule, Rule::Trend);
    assert_eq!(judge_level(now(T), &series, &exact.with_trend(14 * DAY as u32, in_s as u32 - 1).unwrap()).rule, Rule::Within);

    // Without a trend in the limits no line is drawn.
    let f = judge_level(now(T), &series, &exact);
    assert_eq!((f.rule, f.read.full_in_s), (Rule::Within, None));
    // Also not through readings that are a little ahead of now.
    let f = judge_level(now(T), &[r(T, 10), r(T + 50, 20), r(T + 100, 30)], &exact);
    assert_eq!((f.rule, f.read.count, f.read.full_in_s), (Rule::Within, 3, None));

    // Flat and falling lines never reach the ceiling.
    for per_hour in [0, -2] {
        let f = judge_level(now(T), &hourly(14, 5000, per_hour, |_| 0), &trend(30));
        assert_eq!((f.rule, f.read.full_in_s), (Rule::Within, None), "{per_hour}");
    }

    // A wobble of 150 up and down around the same line moves the answer by less than a day.
    let f = judge_level(now(T), &hourly(14, 1000, 10, |h| [150, -150, 40, -90, 0][(h % 5) as usize]), &trend(30));
    assert_eq!(f.rule, Rule::Trend);
    assert!(f.read.full_in_s.unwrap().abs_diff(564 * HOUR) < DAY, "{:?}", f.read.full_in_s);

    // Six days of readings are less than half of two weeks: too little for a line.
    let f = judge_level(now(T), &hourly(6, 1000, 20, |_| 0), &trend(30));
    assert_eq!((f.rule, f.read.full_in_s), (Rule::Within, None));
    let f = judge_level(now(T), &hourly(7, 1000, 20, |_| 0), &trend(30));
    assert_eq!(f.rule, Rule::Trend, "seven days are half");

    // A line whose mean is over the ceiling already has reached it.
    let f = judge_level(now(T), &hourly(14, 20_000, 10, |_| 0), &LevelLimits::new(Some(10_000), 800, 900, 1, 2 * HOUR as u32, 2).unwrap().with_trend(14 * DAY as u32, 1).unwrap());
    assert_eq!(f.read.full_in_s, Some(0));
}

#[test]
fn the_line_with_large_numbers() {
    // Bytes of a large store: 2^60 now, a ceiling of 2^62, and 2^50 more every hour. (2^62 - 2^60) / 2^50 = 3,072 hours.
    let per_hour = 1i64 << 50;
    let start = (1i64 << 60) - per_hour * 14 * 24;
    let series = hourly(14, start, per_hour, |_| 0);
    let l = LevelLimits::new(Some(1 << 62), 800, 900, 6 * HOUR as u32, 2 * HOUR as u32, 3).unwrap().with_trend(14 * DAY as u32, u32::MAX).unwrap();
    let f = judge_level(now(T), &series, &l);
    assert_eq!(f.rule, Rule::Trend);
    assert!(f.read.full_in_s.unwrap().abs_diff(3072 * HOUR) <= HOUR, "{:?}", f.read.full_in_s);

    // Two weeks of readings a minute apart, 2^62 at the start and 2^45 more each minute: 2^63 after 2^17 minutes.
    let minutes = 14 * 24 * 60u64;
    let series: Vec<Reading> = (0..=minutes).map(|m| r(T - (minutes - m) * 60, (1 << 62) + (m << 45))).collect();
    let l = LevelLimits::new(Some(1 << 63), 800, 900, 6 * HOUR as u32, 2 * HOUR as u32, 3).unwrap().with_trend(14 * DAY as u32, u32::MAX).unwrap();
    let f = judge_level(now(T), &series, &l);
    assert_eq!(f.rule, Rule::Trend);
    assert!(f.read.full_in_s.unwrap().abs_diff(((1 << 17) - minutes) * 60) <= 120, "{:?}", f.read.full_in_s);

    // The largest numbers there are: no panic, and still an answer.
    let top = [r(0, 0), r(u64::MAX / 2, u64::MAX / 2), r(u64::MAX - AHEAD_OK_S, u64::MAX)];
    let l = LevelLimits::new(Some(u64::MAX), 1, 1000, u32::MAX, u32::MAX, 2).unwrap().with_trend(u32::MAX, u32::MAX).unwrap();
    let f = judge_level(now(u64::MAX - AHEAD_OK_S), &top[1..], &l);
    assert_eq!(f.rule, Rule::HighOnce);
    let f = judge_level(now(u64::MAX), &top, &l);
    assert_eq!(f.advice, Advice::Look);
}

fn counter() -> CounterLimits {
    // Look from 5 an hour, more room from 20 an hour; the last hour; readings at least ten minutes apart; five minutes old.
    CounterLimits::new(5, 20, 3600, 600, 300).unwrap()
}
fn count(series: &[Reading]) -> Finding {
    judge_counter(now(T), series, &counter())
}

#[test]
fn a_counter_at_its_marks() {
    let half = |a, b, c| [r(T - 3600, a), r(T - 1800, b), r(T, c)];
    for (series, advice, rule, rise) in [
        (half(7, 7, 7), Advice::Hold, Rule::Within, 0),
        (half(7, 9, 11), Advice::Hold, Rule::Within, 4),
        (half(7, 9, 12), Advice::Look, Rule::Rising, 5),
        (half(7, 20, 26), Advice::Look, Rule::Rising, 19),
        (half(7, 20, 27), Advice::MoreRoom, Rule::Fast, 20),
    ] {
        let f = count(&series);
        assert_eq!((f.advice, f.rule, f.read.rise, f.read.at_least), (advice, rule, rise, false), "{series:?}");
        assert_eq!((f.read.count, f.read.span_s), (3, 3600));
    }
    // The rate counts, not the sum: 5 in half an hour are 10 an hour.
    let f = count(&[r(T - 1800, 0), r(T, 5)]);
    assert_eq!((f.rule, f.read.rise, f.read.span_s), (Rule::Rising, 5, 1800));
    let f = count(&[r(T - 1800, 0), r(T, 10)]);
    assert_eq!(f.rule, Rule::Fast);
    // What rose before the hour does not count.
    let f = count(&[r(T - 7200, 0), r(T - 3601, 500), r(T - 1800, 500), r(T, 501)]);
    assert_eq!((f.rule, f.read.count, f.read.rise), (Rule::Within, 2, 1));
}

#[test]
fn a_counter_after_a_start_of_the_machine() {
    // 100, 130, then 4: the machine started anew and counted 4 since. At least 30 + 4.
    let f = count(&[r(T - 3600, 100), r(T - 1800, 130), r(T, 4)]);
    assert_eq!((f.advice, f.rule, f.read.rise, f.read.at_least), (Advice::MoreRoom, Rule::Fast, 34, true));
    let f = count(&[r(T - 3600, 100), r(T - 1800, 0), r(T, 0)]);
    assert_eq!((f.rule, f.read.rise, f.read.at_least), (Rule::Within, 0, true));
    let f = count(&[r(T - 3600, 0), r(T - 2400, u64::MAX), r(T - 1200, 1), r(T, u64::MAX)]);
    assert_eq!((f.rule, f.read.rise, f.read.at_least), (Rule::Fast, u64::MAX, true), "the sum stops at the largest number");
}

#[test]
fn a_counter_that_is_not_known() {
    assert_eq!(count(&[]).rule, Rule::Missing);
    let f = count(&[r(T, 900)]);
    assert_eq!((f.advice, f.rule, f.read.count), (Advice::Hold, Rule::TooFew, 1));
    // Ten minutes apart is the least.
    assert_eq!(count(&[r(T - 599, 0), r(T, 900)]).rule, Rule::TooFew);
    assert_eq!(count(&[r(T - 600, 0), r(T, 900)]).rule, Rule::Fast);
    assert_eq!(count(&[r(T - 3600, 0), r(T - 301, 900)]).rule, Rule::TooOld);
    assert_eq!(count(&[r(T - 3600, 0), r(T - 300, 900)]).rule, Rule::Fast);
    assert_eq!(count(&[r(T - 100, 0), r(T - 200, 900)]).rule, Rule::OutOfOrder);
    assert_eq!(count(&[r(T - 3600, 0), r(T + AHEAD_OK_S + 1, 900)]).rule, Rule::TimeAhead);
    assert_eq!(judge_counter(Now { at_s: T, clock_set: false }, &[r(T - 3600, 0), r(T, 900)], &counter()).rule, Rule::ClockNotSet);
}

#[test]
fn the_answer_for_a_machine() {
    let within = level(&three(1, 1, 1));
    let missing = level(&[]);
    let near = level(&three(850, 850, 850));
    let over = level(&three(950, 950, 950));
    let fast = count(&[r(T - 1800, 0), r(T, 900)]);

    let s = overall(&[]);
    assert_eq!((s.advice, s.by, s.not_known, s.of, s.words()), (Advice::Hold, None, 0, 0, "hold: not known"));
    let s = overall(&[within, within]);
    assert_eq!((s.advice, s.by, s.not_known, s.of, s.words()), (Advice::Hold, Some(0), 0, 2, "hold"));
    let s = overall(&[within, missing, within]);
    assert_eq!((s.advice, s.by, s.not_known, s.words()), (Advice::Hold, Some(1), 1, "hold: not known"));
    // A figure that is not known does not hide one that warns, and is still counted.
    let s = overall(&[missing, near, within]);
    assert_eq!((s.advice, s.by, s.not_known, s.words()), (Advice::Look, Some(1), 1, "look"));
    // The first of the gravest is named.
    let s = overall(&[missing, near, over, fast, missing]);
    assert_eq!((s.advice, s.by, s.not_known, s.of, s.words()), (Advice::MoreRoom, Some(2), 2, 5, "more room is needed"));
    let s = overall(&[fast, over]);
    assert_eq!(s.by, Some(0));
    assert!(Advice::Hold < Advice::Look && Advice::Look < Advice::MoreRoom);
}

/// A small generator of its own, so that a failure can be repeated from its number.
struct Dice(u64);
impl Dice {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn same_but_times(a: Finding, b: Finding) -> bool {
    let strip = |mut f: Finding| {
        f.read.latest = f.read.latest.map(|x| r(0, x.value));
        f
    };
    strip(a) == strip(b)
}

#[test]
fn random_series() {
    let mut d = Dice(20270102);
    for round in 0..20_000u32 {
        let full = 1 + d.below(1 << 31);
        let look = 1 + d.below(1000) as u16;
        let more = look + d.below(1001 - look as u64) as u16;
        let sustain = 1 + d.below(2 * DAY) as u32;
        let l = LevelLimits::new(Some(full), look, more, sustain, 1 + d.below(DAY) as u32, 2 + d.below(4) as u16).unwrap();
        let l = l.with_trend(1 + d.below(30 * DAY) as u32, 1 + d.below(90 * DAY) as u32).unwrap();
        let c = CounterLimits::new(1 + d.below(50), 50 + d.below(500), 1 + HOUR as u32 + d.below(DAY) as u32, 1 + d.below(HOUR) as u32, 1 + d.below(DAY) as u32).unwrap();

        let n = d.below(40) as usize;
        let mut at = T - d.below(40 * DAY);
        let mut value = d.below(full + full / 4);
        let mut series = Vec::with_capacity(n);
        for _ in 0..n {
            series.push(r(at, value));
            at += d.below(2 * DAY);
            value = match d.below(4) {
                0 => d.below(full + full / 4),
                1 => value.saturating_sub(d.below(full / 8 + 1)),
                _ => value + d.below(full / 8 + 1),
            };
        }
        let when = now(T + d.below(3 * DAY));
        let (a, b) = (judge_level(when, &series, &l), judge_counter(when, &series, &c));
        assert_eq!(a.advice == Advice::Hold, matches!(a.rule, Rule::Within) || a.rule.not_known(), "{round}");
        assert_eq!((a.read.rise, a.read.at_least, b.read.low, b.read.full_in_s), (0, false, 0, None), "{round}");

        // Another start of the clock changes nothing.
        let by = d.below(1 << 40);
        let later: Vec<Reading> = series.iter().map(|x| r(x.at_s + by, x.value)).collect();
        let then = now(when.at_s + by);
        assert!(same_but_times(a, judge_level(then, &later, &l)), "{round}");
        assert!(same_but_times(b, judge_counter(then, &later, &c)), "{round}");

        // The same readings, each higher by the same amount, never give a milder answer.
        let up = d.below(full);
        let higher: Vec<Reading> = series.iter().map(|x| r(x.at_s, x.value + up)).collect();
        let h = judge_level(when, &higher, &l);
        assert!(h.advice >= a.advice, "{round}: {a:?} then {h:?}");
        if let (Some(before), Some(after)) = (a.read.full_in_s, h.read.full_in_s) {
            assert!(after <= before, "{round}");
        }

        // The answer for the machine is the gravest of the two.
        let s = overall(&[a, b]);
        assert_eq!(s.advice, a.advice.max(b.advice), "{round}");
        assert_eq!(s.not_known, a.rule.not_known() as u32 + b.rule.not_known() as u32, "{round}");
    }
}

#[test]
fn random_numbers_of_any_size_never_stop_the_program() {
    let mut d = Dice(7);
    let wide = |d: &mut Dice| d.next() << d.below(12) >> d.below(53);
    for _ in 0..20_000u32 {
        let l = LevelLimits::new(Some(wide(&mut d)), 1 + d.below(500) as u16, 500 + d.below(501) as u16, 1 + wide(&mut d) as u32 / 2, 1 + wide(&mut d) as u32 / 2, 2).unwrap();
        let l = l.with_trend(1 + wide(&mut d) as u32 / 2, 1 + wide(&mut d) as u32 / 2).unwrap();
        let c = CounterLimits::new(1 + wide(&mut d) / 2, u64::MAX - d.below(9), u32::MAX, 1 + d.below(9) as u32, 1 + wide(&mut d) as u32 / 2).unwrap();
        let mut series: Vec<Reading> = (0..d.below(12)).map(|_| r(wide(&mut d), wide(&mut d))).collect();
        if d.below(8) > 0 {
            series.sort_by_key(|x| x.at_s);
        }
        let when = Now { at_s: wide(&mut d), clock_set: d.below(16) > 0 };
        let _ = overall(&[judge_level(when, &series, &l), judge_counter(when, &series, &c)]).words();
    }
}
