// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The clock against a model of what it cannot see: true time, an oscillator that
//! drifts, and time sources that are right to within what they state, or are not.
//!
//! The backlog lists "clock drift" among the fault cases to cover. Everything here is
//! simulated: the drift figures are made up, and no oscillator or time source of a real
//! board is behind any of it.

use evidence_time::{relate, Clock, Config, Reading, Refusal, Relation, Source, Span, Stamp, State, UNBOUNDED};

/// Common time at the start of every run, microseconds since the Unix epoch.
const EPOCH: u64 = 1_798_200_000_000_000;
const SECOND: u64 = 1_000_000;

/// A 64-bit linear congruential generator with the usual constants: the same numbers
/// on every run.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below
    }

    fn between(&mut self, low: i64, high: i64) -> i64 {
        low + self.next((high - low + 1) as u64) as i64
    }
}

/// True time, and a counter that gains or loses `ppm` parts per million against it.
struct Oscillator {
    true_us: u64,
    mono_us: u64,
    ppm: i64,
}

impl Oscillator {
    fn new(started_us: u64, ppm: i64) -> Self {
        Oscillator { true_us: 0, mono_us: started_us, ppm }
    }

    /// Let `dt_us` of true time pass. The error is rounded toward zero, so the counter
    /// is never off by more than its rate allows.
    fn run(&mut self, dt_us: u64) {
        self.true_us += dt_us;
        self.mono_us = (self.mono_us as i64 + dt_us as i64 + dt_us as i64 * self.ppm / 1_000_000) as u64;
    }

    fn wall(&self) -> u64 {
        EPOCH + self.true_us
    }

    /// A time source that is right to within what it states.
    fn truthful(&self, rng: &mut Lcg, uncertainty_us: u64) -> Reading {
        let off = rng.between(-(uncertainty_us as i64), uncertainty_us as i64);
        Reading { wall_us: (self.wall() as i64 + off) as u64, uncertainty_us, source: Source::Sntp, authenticated: true }
    }
}

fn holds(stamp: &Stamp, true_wall_us: u64) -> bool {
    stamp.interval().is_some_and(|i| i.earliest_us <= true_wall_us && true_wall_us <= i.latest_us)
}

#[test]
fn true_time_is_inside_every_bound_while_the_drift_is_as_stated() {
    let cfg = Config { drift_ppm: 50, max_resync_step_us: 3_600 * SECOND, limit_us: 100_000 };
    let mut rng = Lcg(0x7131);
    let mut osc = Oscillator::new(7 * SECOND, 0);
    let mut clock = Clock::new(cfg).unwrap();
    // events from before the clock was set, and from all along: (monotonic time, true time)
    let mut events: Vec<(u64, u64)> = Vec::new();
    let (mut checked, mut widest, mut synchronised_at) = (0u64, 0u64, None);

    for step in 0..40_000u32 {
        osc.ppm = rng.between(-50, 50);
        osc.run(1_000 + rng.next(20 * SECOND));
        if step % 97 == 0 {
            events.push((osc.mono_us, osc.wall()));
        }
        if step >= 20 && rng.next(8) == 0 {
            let good_to = 100 + rng.next(50_000);
            let reading = osc.truthful(&mut rng, good_to);
            match clock.offer(osc.mono_us, reading) {
                Ok(taken) => assert!(!taken.disagreed && !taken.provisional, "step {step}"),
                Err(refusal) => assert_eq!(refusal, Refusal::NotBetter, "step {step}"),
            }
            synchronised_at.get_or_insert(step);
        }
        if clock.state() != State::Synchronised {
            assert_eq!(clock.stamp(osc.mono_us, 0).uncertainty_us, UNBOUNDED);
            continue;
        }
        let now = clock.stamp(osc.mono_us, 0);
        assert!(holds(&now, osc.wall()), "step {step}: {now:?} against {}", osc.wall());
        widest = widest.max(now.uncertainty_us);
        // an earlier event, dated from where the clock stands now
        let (mono_us, wall_us) = events[rng.next(events.len() as u64) as usize];
        assert!(holds(&clock.stamp(mono_us, 0), wall_us), "step {step}: an event at {mono_us}");
        checked += 2;
    }
    let stats = clock.stats();
    assert_eq!((stats.disagreements, stats.refused_step, stats.refused_not_authenticated), (0, 0, 0));
    assert!(stats.taken > 1_000 && stats.refused_not_better > 1_000, "{stats:?}");
    assert!(synchronised_at.is_some() && checked > 79_000, "{checked}");
    // the bound did real work: it was at times over 50 ms and never anywhere near a second
    assert!((50_000..200_000).contains(&widest), "{widest}");
}

#[test]
fn a_bound_narrower_than_the_stated_drift_would_not_hold() {
    // the same run with the clock told its oscillator is ten times better than it is:
    // the test above is not passing by having bounds too wide to fail
    let told = Config { drift_ppm: 5, max_resync_step_us: 3_600 * SECOND, limit_us: 100_000 };
    let mut rng = Lcg(0x7131);
    let mut osc = Oscillator::new(7 * SECOND, 0);
    let mut clock = Clock::new(told).unwrap();
    let (mut outside, mut disagreed) = (0u32, 0u32);
    for _ in 0..40_000u32 {
        osc.ppm = rng.between(30, 50);
        osc.run(1_000 + rng.next(20 * SECOND));
        if rng.next(8) == 0 {
            let good_to = 100 + rng.next(500);
            let reading = osc.truthful(&mut rng, good_to);
            disagreed += clock.offer(osc.mono_us, reading).is_ok_and(|t| t.disagreed) as u32;
        }
        if clock.state() == State::Synchronised {
            outside += !holds(&clock.stamp(osc.mono_us, 0), osc.wall()) as u32;
        }
    }
    assert!(outside > 1_000, "{outside}");
    // and the clock noticed, each time a truthful reading came in too far from it
    assert!(disagreed > 100 && clock.stats().disagreements == disagreed, "{disagreed}");
}

#[test]
fn an_oscillator_worse_than_stated_shows_as_a_disagreement() {
    // stated 20 ppm, in truth 200; set every 100 s by a source good to a millisecond
    let cfg = Config { drift_ppm: 20, max_resync_step_us: 3_600 * SECOND, limit_us: 100_000 };
    let mut osc = Oscillator::new(0, 200);
    let mut clock = Clock::new(cfg).unwrap();
    let exact = |osc: &Oscillator| Reading { wall_us: osc.wall(), uncertainty_us: 1_000, source: Source::Sntp, authenticated: true };
    assert!(!clock.offer(osc.mono_us, exact(&osc)).unwrap().disagreed);
    osc.run(100 * SECOND);
    // the clock is 20 ms ahead and believes itself good to 3 ms
    let before = clock.stamp(osc.mono_us, 0);
    assert_eq!((before.wall_us.unwrap() - osc.wall(), before.uncertainty_us), (20_000, 1_000 + 2_001));
    assert!(!holds(&before, osc.wall()), "with a wrong drift figure the bound is wrong, and nothing in the clock can know");
    let taken = clock.offer(osc.mono_us, exact(&osc)).unwrap();
    assert_eq!((taken.step_us, taken.disagreed), (Some(-20_000), true));
    // from then on the bound holds both what the clock said and what the source said
    let after = clock.stamp(osc.mono_us, 0);
    assert_eq!(after.uncertainty_us, 20_000 + 3_001);
    assert!(holds(&after, osc.wall()));
    // it happens again at every second reading (the one after a disagreement fits inside
    // the widened bound): a count that keeps rising is the sign
    for reading in 2..=10 {
        osc.run(100 * SECOND);
        assert_eq!(clock.offer(osc.mono_us, exact(&osc)).unwrap().disagreed, reading % 2 == 1, "reading {reading}");
    }
    assert_eq!(clock.stats().disagreements, 5);
}

#[test]
fn a_false_time_is_flagged_and_does_not_shrink_the_bound_around_itself() {
    let cfg = Config { drift_ppm: 50, max_resync_step_us: 3_600 * SECOND, limit_us: 100_000 };
    let mut rng = Lcg(42);
    let mut osc = Oscillator::new(3 * SECOND, 35);
    let mut clock = Clock::new(cfg).unwrap();
    clock.offer(osc.mono_us, osc.truthful(&mut rng, 5_000)).unwrap();
    osc.run(60 * SECOND);

    // a reading that passes as authenticated, 30 s ahead, claiming to be good to 1 ms
    let lie = Reading { wall_us: osc.wall() + 30 * SECOND, uncertainty_us: 1_000, source: Source::Sntp, authenticated: true };
    let taken = clock.offer(osc.mono_us, lie).unwrap();
    assert!(taken.disagreed && taken.step_us.unwrap().abs_diff(30 * SECOND as i64) < 20_000);
    let s = clock.stamp(osc.mono_us, 0);
    assert!(s.uncertainty_us > 30 * SECOND, "{}", s.uncertainty_us);
    assert!(holds(&s, osc.wall()), "true time is still inside: the bound holds what the clock said before");
    assert!(clock.condition(osc.mono_us).is_some(), "and the clock reports itself as too uncertain");

    // the next truthful reading agrees with that wide bound, is more certain, and is taken
    osc.run(60 * SECOND);
    let taken = clock.offer(osc.mono_us, osc.truthful(&mut rng, 5_000)).unwrap();
    assert!(!taken.disagreed && taken.step_us.unwrap() < -29 * SECOND as i64);
    let s = clock.stamp(osc.mono_us, 0);
    assert!(s.uncertainty_us == 5_000 && holds(&s, osc.wall()));
    assert_eq!(clock.condition(osc.mono_us), None);

    // a lie of two hours is over the step limit: refused, the clock is as it was
    let lie = Reading { wall_us: osc.wall() + 7_200 * SECOND, ..lie };
    assert!(matches!(clock.offer(osc.mono_us, lie), Err(Refusal::StepTooLarge { .. })));
    assert_eq!(clock.stamp(osc.mono_us, 0), s);

    // what this cannot do: two lies in a row that agree with each other. The first is
    // flagged; the second fits inside the wide bound and is taken as the truth.
    let lie = Reading { wall_us: osc.wall() + 30 * SECOND, uncertainty_us: 1_000, source: Source::Sntp, authenticated: true };
    assert!(clock.offer(osc.mono_us, lie).unwrap().disagreed);
    assert!(!clock.offer(osc.mono_us, Reading { uncertainty_us: 900, ..lie }).unwrap().disagreed);
    assert!(!holds(&clock.stamp(osc.mono_us, 0), osc.wall()));
}

#[test]
fn two_sensors_never_put_two_events_in_the_wrong_order() {
    let mut rng = Lcg(0xD3);
    let cfg = |drift_ppm| Config { drift_ppm, max_resync_step_us: 3_600 * SECOND, limit_us: 100_000 };
    let mut sensors = [(Oscillator::new(11 * SECOND, 0), Clock::new(cfg(40)).unwrap()), (Oscillator::new(977 * SECOND, 0), Clock::new(cfg(90)).unwrap())];
    // what each sensor timed: its monotonic time and the true time, for the same moments
    let mut moments: Vec<([u64; 2], u64)> = Vec::new();
    let (mut before, mut after, mut overlapping, mut same) = (0u32, 0u32, 0u32, 0u32);

    for step in 0..30_000u32 {
        let dt = 500 + rng.next(3 * SECOND);
        for (k, (osc, clock)) in sensors.iter_mut().enumerate() {
            let most = if k == 0 { 40 } else { 90 };
            osc.ppm = rng.between(-most, most);
            osc.run(dt);
            // the second sensor is set less often and less well
            if rng.next(if k == 0 { 10 } else { 40 }) == 0 {
                let good_to = if k == 0 { 200 + rng.next(2_000) } else { 2_000 + rng.next(30_000) };
                let reading = osc.truthful(&mut rng, good_to);
                let _ = clock.offer(osc.mono_us, reading);
            }
        }
        moments.push(([sensors[0].0.mono_us, sensors[1].0.mono_us], sensors[0].0.wall()));
        if step < 200 || sensors.iter().any(|(_, c)| c.state() != State::Synchronised) {
            continue;
        }
        // one moment as the first sensor timed it, another as the second did: mostly a
        // recent one, so that the bounds matter
        let pick = |rng: &mut Lcg| {
            let among = if rng.next(4) == 0 { moments.len() as u64 } else { 12 };
            moments[moments.len() - 1 - rng.next(among) as usize]
        };
        let (a, b) = (pick(&mut rng), if rng.next(5) == 0 { *moments.last().unwrap() } else { pick(&mut rng) });
        let (sa, sb) = (sensors[0].1.stamp(a.0[0], 0), sensors[1].1.stamp(b.0[1], 0));
        match relate(&sa, &sb) {
            Relation::Before => {
                assert!(a.1 < b.1, "step {step}");
                before += 1;
            }
            Relation::After => {
                assert!(a.1 > b.1, "step {step}");
                after += 1;
            }
            Relation::Overlapping(o) => {
                assert!(o.from_us <= o.until_us && (o.a_uncertainty_us, o.b_uncertainty_us) == (sa.uncertainty_us, sb.uncertainty_us));
                overlapping += 1;
            }
            Relation::Unknown => panic!("both clocks are synchronised"),
        }
        if a.1 == b.1 {
            assert!(matches!(relate(&sa, &sb), Relation::Overlapping(_)), "step {step}: one moment, seen twice, put in an order");
            same += 1;
        }
        assert!(holds(&sa, a.1) && holds(&sb, b.1));
    }
    // every answer occurred often: the run does not pass by never committing to an order
    assert!(before > 5_000 && after > 5_000 && overlapping > 1_000 && same > 1_000, "{before} {after} {overlapping} {same}");
}

#[test]
fn how_long_two_things_overlapped_is_between_the_floor_and_the_ceiling() {
    let mut rng = Lcg(0x5BA9);
    let cfg = |drift_ppm| Config { drift_ppm, max_resync_step_us: 3_600 * SECOND, limit_us: 100_000 };
    let (mut one, mut two) = (Oscillator::new(0, 25), Oscillator::new(400 * SECOND, -70));
    let (mut c1, mut c2) = (Clock::new(cfg(40)).unwrap(), Clock::new(cfg(90)).unwrap());
    c1.offer(one.mono_us, one.truthful(&mut rng, 800)).unwrap();
    c2.offer(two.mono_us, two.truthful(&mut rng, 12_000)).unwrap();
    // one timeline, sampled every 50 ms: (first sensor's time, second sensor's time, true time)
    let mut line = Vec::new();
    for _ in 0..4_000 {
        one.run(50_000);
        two.run(50_000);
        line.push((one.mono_us, two.mono_us, one.wall()));
    }
    let (mut some_certain, mut none_certain) = (0u32, 0u32);
    for _ in 0..20_000 {
        let mut ends = [rng.next(4_000) as usize, rng.next(4_000) as usize, rng.next(4_000) as usize, rng.next(4_000) as usize];
        ends[..2].sort_unstable();
        ends[2..].sort_unstable();
        let [a0, a1, b0, b1] = ends;
        let a = Span::new(&c1.stamp(line[a0].0, 0), &c1.stamp(line[a1].0, 0)).unwrap();
        let b = Span::new(&c2.stamp(line[b0].1, 0), &c2.stamp(line[b1].1, 0)).unwrap();
        let truly = line[a1].2.min(line[b1].2).saturating_sub(line[a0].2.max(line[b0].2));
        let o = a.overlap(&b);
        assert!(o.certain_us <= truly && truly <= o.possible_us, "{o:?} against {truly}");
        assert_eq!(o, b.overlap(&a));
        if o.certain_us > 0 {
            some_certain += 1;
        } else {
            none_certain += 1;
        }
    }
    assert!(some_certain > 5_000 && none_certain > 5_000, "{some_certain} {none_certain}");
}
