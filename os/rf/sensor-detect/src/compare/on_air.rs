// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What several sensors measured where one of them says something stays on air.
//!
//! A unit that has spectra sends each occupied span of each window; the node follows
//! the spans and applies the two rules ([`Event::Steady`], [`Event::Periodic`]). When a
//! rule fires on one sensor's span, this lays beside it what every other sensor has for
//! that stretch of the band and of time:
//!
//! | The other sensor | Meaning |
//! |---|---|
//! | [`OtherOnAir::Fired`] | The same rule fired there on a span that meets this one, in a window that can have shared time with this one |
//! | [`OtherOnAir::Measured`] | It measured a span that meets this one in such a window, and that rule had not fired on it: its count may have begun again after a lost record, or by its measure the span does not stay on air |
//! | [`OtherOnAir::NothingThere`] | It measures spans, it was receiving for the whole stretch, nothing of what it sent is missing, its floor was not said to be outside its range, and it reported no span there |
//! | [`OtherOnAir::NoSpans`] | The same, but it has never sent a span: nothing says it measures what stays on air at all |
//! | the rest | As for a window of bursts ([`Other`]): its silence says nothing, and why |
//!
//! Only `NothingThere` is a sensor that looked and found nothing, and it rests on the
//! unit having measured every window of the stretch, which no record states: a unit
//! that sends spans sends none for a window with nothing in it.
//!
//! A span that meets another in frequency and may have shared time with it is not
//! thereby the same emitter. This proposes nothing, as the rest of the module does not.

use super::{Compare, Other, Sensor, Stretch};
use crate::{Event, Stamp};
use rf_evidence::RuleRef;

/// Spans kept for each sensor. An older one makes room; if a rule had fired on it and
/// it was not yet compared, that is counted.
pub const SPANS_KEPT: usize = 32;

/// One span one sensor measured over one window.
#[derive(Debug, Clone, Copy)]
pub(super) struct Measured {
    boot: u32,
    low_hz: u64,
    high_hz: u64,
    /// The window's start in common time, and its length on the unit's clock.
    stamp: Stamp,
    window_us: u32,
    stretch: Option<Stretch>,
    followed: bool,
    /// The rule that fired on it, if one did.
    fired: Option<RuleRef>,
    /// Nothing is left to compare: no rule fired on it, or it was compared.
    done: bool,
}

/// The other sensor's span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Seen {
    pub boot: u32,
    pub low_hz: u64,
    pub high_hz: u64,
    /// The start of the window it was measured over, in common time.
    pub stamp: Stamp,
    /// Whether that sensor's path followed it; one it did not follow comes to no rule.
    pub followed: bool,
    /// The rule that fired on it there, if any.
    pub fired: Option<RuleRef>,
    /// The two windows certainly shared time. `false`: they can have, as far as the
    /// bounds allow saying.
    pub surely: bool,
}

/// What another sensor has for the span and the stretch of a firing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtherOnAir {
    /// The sensor the firing is from.
    Itself,
    Fired(Seen),
    Measured(Seen),
    NothingThere,
    NoSpans,
    ReceptionDegraded,
    RecordsMissing,
    NotReceiving,
    NotCovered,
    NoCommonTime,
    NotKept,
}

/// One firing of a rule for what stays on air, with what every sensor of the site has
/// for its span over its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnAirCompared<const S: usize> {
    /// The sensor whose span the rule fired on, as the caller numbers them.
    pub sensor: usize,
    pub boot: u32,
    pub rule: RuleRef,
    pub low_hz: u64,
    pub high_hz: u64,
    /// The window's start in common time, and its length on the unit's clock.
    pub stamp: Stamp,
    pub window_us: u32,
    pub others: [OtherOnAir; S],
}

impl<const S: usize> OnAirCompared<S> {
    /// Sensors on whose span there the same rule fired, this one included.
    pub fn fired_at(&self) -> usize {
        1 + self.others.iter().filter(|o| matches!(o, OtherOnAir::Fired(_))).count()
    }

    /// Sensors that measured a span there, whatever came of it, this one included.
    pub fn measured_at(&self) -> usize {
        1 + self.others.iter().filter(|o| matches!(o, OtherOnAir::Fired(_) | OtherOnAir::Measured(_))).count()
    }

    /// Sensors that measure spans, were receiving the whole stretch, whole, and
    /// reported none there.
    pub fn looked_and_found_nothing(&self) -> usize {
        self.others.iter().filter(|o| matches!(o, OtherOnAir::NothingThere)).count()
    }
}

/// The band a span covers, as its evidence record states it.
fn band(centre_hz: u64, width_hz: u32) -> (u64, u64) {
    let half = (width_hz / 2) as u64;
    (centre_hz.saturating_sub(half), centre_hz.saturating_add(half))
}

impl<const S: usize, const W: usize> Compare<S, W> {
    /// A span, or a rule that fired on one. The caller has checked `sensor`.
    pub(super) fn on_air_event(&mut self, sensor: usize, event: &Event) {
        let (boot, mono_us, found, rule) = match event {
            Event::Span(m) => {
                self.stats.spans += 1;
                let (low_hz, high_hz) = band(m.span.centre_hz, m.span.width_hz);
                let stretch = Stretch::of(&m.stamp, m.window_us as u64, self.cfg.drift_ppm).filter(|_| m.stamp.source.scale() == Some(self.scale));
                let s = &mut self.sensors[sensor];
                s.measures = true;
                if let Some(old) = s.spans[s.next_span] {
                    self.stats.on_air_not_compared += u64::from(!old.done);
                    s.spans_forgotten_until = s.spans_forgotten_until.max(old.stretch.map_or(u64::MAX, |x| x.latest_end));
                }
                s.spans[s.next_span] = Some(Measured { boot: m.boot, low_hz, high_hz, stamp: m.stamp, window_us: m.window_us, stretch, followed: m.followed, fired: None, done: true });
                s.next_span = (s.next_span + 1) % SPANS_KEPT;
                return;
            }
            Event::Steady(f) => (f.boot, f.stamp.mono_us, band(f.detection.found.centre_hz, f.detection.found.width_hz), f.detection.evidence.emitter.map(|e| e.rule)),
            Event::Periodic(f) => (f.boot, f.stamp.mono_us, band(f.detection.found.centre_hz, f.detection.found.width_hz), f.detection.evidence.emitter.map(|e| e.rule)),
            _ => return,
        };
        self.stats.on_air_firings += 1;
        // the path sends a span before the rule that fires on it
        let own = |m: &&mut Measured| m.boot == boot && m.stamp.mono_us == mono_us && (m.low_hz, m.high_hz) == found && m.fired.is_none();
        match (self.sensors[sensor].spans.iter_mut().flatten().find(own), rule) {
            (Some(m), Some(rule)) => (m.fired, m.done) = (Some(rule), false),
            _ => self.stats.on_air_unmatched += 1,
        }
    }

    /// Compare every firing for what stays on air whose window can no longer be going
    /// on at `now_us` of the caller's clock, less the settle time. A firing on a window
    /// with no common time is compared at once: there is nothing to wait for.
    pub fn tick_on_air(&mut self, now_us: u64, mut sink: impl FnMut(OnAirCompared<S>)) {
        for sensor in 0..S {
            for at in 0..SPANS_KEPT {
                let due = self.sensors[sensor].spans[at].is_some_and(|m| !m.done && m.stretch.is_none_or(|x| x.latest_end.saturating_add(self.cfg.settle_us) <= now_us));
                if due {
                    self.settle_on_air(sensor, at, &mut sink);
                }
            }
        }
    }

    /// Compare every such firing still waiting, as at the end of a run.
    pub fn finish_on_air(&mut self, mut sink: impl FnMut(OnAirCompared<S>)) {
        for sensor in 0..S {
            for at in 0..SPANS_KEPT {
                self.settle_on_air(sensor, at, &mut sink);
            }
        }
    }

    fn settle_on_air(&mut self, sensor: usize, at: usize, sink: &mut impl FnMut(OnAirCompared<S>)) {
        let Some(m) = self.sensors[sensor].spans[at].filter(|m| !m.done) else { return };
        let Some(rule) = m.fired else { return };
        let mut others = [OtherOnAir::Itself; S];
        for (other, verdict) in others.iter_mut().enumerate() {
            if other != sensor {
                *verdict = self.other_on_air(&m, rule, &self.sensors[other]);
            }
        }
        self.stats.on_air_compared += 1;
        sink(OnAirCompared { sensor, boot: m.boot, rule, low_hz: m.low_hz, high_hz: m.high_hz, stamp: m.stamp, window_us: m.window_us, others });
        if let Some(m) = self.sensors[sensor].spans[at].as_mut() {
            m.done = true;
        }
    }

    /// What `o` has for the span `m`, on which `rule` fired.
    fn other_on_air(&self, m: &Measured, rule: RuleRef, o: &Sensor<W>) -> OtherOnAir {
        if !(o.band.0 <= m.low_hz && m.high_hz <= o.band.1) {
            return OtherOnAir::NotCovered;
        }
        let Some(p) = m.stretch else { return OtherOnAir::NoCommonTime };

        // A span that meets this one in a window that may have shared time: one whose
        // window surely shared time before one that only may have, and within each,
        // one the same rule fired on before one it did not.
        let mut best: Option<(u8, bool, Seen)> = None;
        for v in o.spans.iter().flatten() {
            let Some(q) = v.stretch.filter(|q| p.may_share(q)) else { continue };
            if !(v.low_hz <= m.high_hz && m.low_hz <= v.high_hz) {
                continue;
            }
            let surely = p.surely_share(&q);
            let same_rule = v.fired == Some(rule);
            let rank = 2 * u8::from(surely) + u8::from(same_rule);
            if best.is_none_or(|(held, _, _)| rank > held) {
                best = Some((rank, same_rule, Seen { boot: v.boot, low_hz: v.low_hz, high_hz: v.high_hz, stamp: v.stamp, followed: v.followed, fired: v.fired, surely }));
            }
        }
        if let Some((_, same_rule, seen)) = best {
            return if same_rule { OtherOnAir::Fired(seen) } else { OtherOnAir::Measured(seen) };
        }

        // no span there: is that worth anything?
        let thinned = o.windows.iter().flatten().any(|v| v.gaps.any() && v.stretch.is_some_and(|q| p.may_share(&q)));
        let forgotten_until = o.said_forgotten_until.max(o.spans_forgotten_until);
        match self.silence(&p, (m.low_hz, m.high_hz), o, forgotten_until, thinned) {
            Other::NothingMatching if o.measures => OtherOnAir::NothingThere,
            Other::NothingMatching => OtherOnAir::NoSpans,
            Other::ReceptionDegraded => OtherOnAir::ReceptionDegraded,
            Other::RecordsMissing => OtherOnAir::RecordsMissing,
            Other::NotReceiving => OtherOnAir::NotReceiving,
            Other::NoCommonTime => OtherOnAir::NoCommonTime,
            // (the remaining answers are not ones silence gives)
            Other::NotKept | Other::NotCovered | Other::Heard(_) | Other::Itself => OtherOnAir::NotKept,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Config, Run};
    use super::*;
    use crate::reception::{Change, Degraded as Outside, Range, Side};
    use crate::{Dropped, Gaps, KeepsAPeriod, OnAir, Source, StaysOnAir, Unit, WindowRef, WindowSummary, UNBOUNDED};
    use rf_evidence::Provenance;
    use spectrum_ingest::{PeriodicDetection, SteadyDetection};

    const SECOND: u64 = 1_000_000;
    const MS: u64 = 1_000;
    const WINDOW: u32 = 400_000;
    const CONFIG: Config = Config { interval_tolerance_us: 100, settle_us: SECOND, drift_ppm: 100 };
    const STEADY: RuleRef = RuleRef { name: "steady-emitter", version: 1 };
    const PERIODIC: RuleRef = RuleRef { name: "periodic-emitter", version: 1 };
    /// A carrier 6 MHz wide at 5.8 GHz: 5.797 to 5.803 GHz.
    const CARRIER: (u64, u32) = (5_800_000_000, 6_000_000);
    const BAND: (u64, u64) = (5_725_000_000, 5_875_000_000);

    fn at(wall_us: u64, bound_us: u64) -> Stamp {
        Stamp { mono_us: wall_us, wall_us: Some(wall_us), uncertainty_us: bound_us, source: Source::Sntp }
    }

    /// A span measured over the window of 400 ms that began at `stamp`.
    fn span_at(stamp: Stamp, (centre_hz, width_hz): (u64, u32), followed: bool) -> Event {
        let span = steady_detector::Span { window_start_us: stamp.mono_us, centre_hz, width_hz, level_db10: 200, duty_pct: Some(100), clipped: false, windows: 1, starts: 0, period_us: None };
        Event::Span(OnAir { boot: 1, span, window_us: WINDOW, level_cdb: -6_000, unit: Unit::CentiDbfs, gain: 1, uncertainty_cdb: 200, followed, stamp })
    }

    /// A window that began at `start_us` of common time, known to 2 ms.
    fn span(start_us: u64, emitter: (u64, u32)) -> Event {
        span_at(at(start_us, 2_000), emitter, true)
    }

    fn provenance(stamp: &Stamp) -> Provenance {
        Provenance { sensor_id: 7, rx_time_us: stamp.mono_us, time_uncertainty_us: 2_000 }
    }

    fn steady_at(stamp: Stamp, (centre_hz, width_hz): (u64, u32)) -> Event {
        let found = steady_detector::Steady {
            window_start_us: stamp.mono_us,
            first_seen_us: stamp.mono_us,
            centre_hz,
            width_hz,
            level_db10: 200,
            duty_pct: 100,
            steady_windows: 3,
            confidence: steady_detector::Confidence::Low,
            plan: None,
        };
        let detection = SteadyDetection { found, evidence: rf_evidence::from_steady(&found, provenance(&stamp)) };
        Event::Steady(StaysOnAir { boot: 1, detection, stamp, first_seen: stamp, whole_since: stamp })
    }

    fn steady(start_us: u64, emitter: (u64, u32)) -> Event {
        steady_at(at(start_us, 2_000), emitter)
    }

    fn periodic(start_us: u64, (centre_hz, width_hz): (u64, u32)) -> Event {
        let stamp = at(start_us, 2_000);
        let found = steady_detector::Periodic {
            window_start_us: start_us,
            first_seen_us: start_us,
            centre_hz,
            width_hz,
            level_db10: 200,
            duty_pct: 25,
            period_us: 3_200,
            starts: 125,
            periodic_windows: 3,
            confidence: steady_detector::Confidence::Low,
            plan: None,
        };
        let detection = PeriodicDetection { found, evidence: rf_evidence::from_periodic(&found, provenance(&stamp)) };
        Event::Periodic(KeepsAPeriod { boot: 1, detection, stamp, first_seen: stamp, whole_since: stamp })
    }

    /// Two sensors on the 5.8 GHz band. Sensor 1 has been there since the start and
    /// said at 60 s that it held nothing back.
    fn site() -> Compare<2, 4> {
        let mut c = Compare::<2, 4>::new(CONFIG, [BAND; 2]).unwrap();
        c.sensors[1].runs[0] = Some(Run { boot: 1, next_seq: 900, first: Some((0, 0)), after: None, last: 60 * SECOND, idle: Some(60 * SECOND) });
        c.sensors[1].timed = true;
        c
    }

    fn give(c: &mut Compare<2, 4>, sensor: usize, events: &[Event]) {
        for e in events {
            c.on_event(sensor, e, |_| panic!("no window of bursts is compared here"));
        }
    }

    /// The steady rule fires on sensor 0's carrier in the window that began at 10 s.
    /// What does sensor 1 have, given `theirs`?
    fn ask_with(mut c: Compare<2, 4>, theirs: &[Event]) -> OtherOnAir {
        give(&mut c, 1, theirs);
        give(&mut c, 0, &[span(10 * SECOND, CARRIER), steady(10 * SECOND, CARRIER)]);
        let mut out = Vec::new();
        c.finish_on_air(|x| out.push(x));
        let mine: Vec<_> = out.iter().filter(|x| x.sensor == 0).collect();
        assert_eq!(mine.len(), 1);
        assert_eq!((mine[0].rule, mine[0].low_hz, mine[0].high_hz, mine[0].window_us, mine[0].others[0]), (STEADY, 5_797_000_000, 5_803_000_000, WINDOW, OtherOnAir::Itself));
        mine[0].others[1]
    }

    fn ask(theirs: &[Event]) -> OtherOnAir {
        ask_with(site(), theirs)
    }

    #[test]
    fn the_other_sensor_fired_there_measured_there_or_looked_and_found_nothing() {
        let t = 10 * SECOND + 137 * MS;
        // the same rule on a span that meets ours, in a window that surely shared time
        let seen = Seen { boot: 1, low_hz: 5_797_000_000, high_hz: 5_803_000_000, stamp: at(t, 2_000), followed: true, fired: Some(STEADY), surely: true };
        assert_eq!(ask(&[span(t, CARRIER), steady(t, CARRIER)]), OtherOnAir::Fired(seen));
        // a span there, and no rule yet
        assert_eq!(ask(&[span(t, CARRIER)]), OtherOnAir::Measured(Seen { fired: None, ..seen }));
        // a span there on which the other rule fired: measured, and what fired is said
        assert_eq!(ask(&[span(t, CARRIER), periodic(t, CARRIER)]), OtherOnAir::Measured(Seen { fired: Some(PERIODIC), ..seen }));
        // one its path had no place to follow
        assert_eq!(ask(&[span_at(at(t, 2_000), CARRIER, false)]), OtherOnAir::Measured(Seen { fired: None, followed: false, ..seen }));
        // spans meet in one frequency, or do not: 2 MHz wide, up to 5.797 GHz or one hertz short of it
        assert!(matches!(ask(&[span(t, (5_796_000_000, 2_000_000))]), OtherOnAir::Measured(Seen { high_hz: 5_797_000_000, .. })));
        assert_eq!(ask(&[span(t, (5_795_999_999, 2_000_000))]), OtherOnAir::NothingThere);
        assert!(matches!(ask(&[span(t, (5_804_000_000, 2_000_000))]), OtherOnAir::Measured(Seen { low_hz: 5_803_000_000, .. })));
        assert_eq!(ask(&[span(t, (5_804_000_002, 2_000_000))]), OtherOnAir::NothingThere);
        // a span of another time is one it measures with, and nothing for this stretch
        assert_eq!(ask(&[span(11 * SECOND, CARRIER), steady(11 * SECOND, CARRIER)]), OtherOnAir::NothingThere);
        // it has never sent a span: whole, there, and nothing says it measures at all
        assert_eq!(ask(&[]), OtherOnAir::NoSpans);
    }

    #[test]
    fn a_window_that_surely_shared_time_is_taken_before_one_that_only_may_have() {
        // the next window of the same grid may have shared time (the bounds meet), no more
        let next = 10 * SECOND + 400 * MS;
        assert!(matches!(ask(&[span(next, CARRIER), steady(next, CARRIER)]), OtherOnAir::Fired(Seen { surely: false, .. })));
        // a span measured in a window that surely did, before one fired on in a window that may have
        let sure = 10 * SECOND + 200 * MS;
        let got = ask(&[span(next, CARRIER), steady(next, CARRIER), span(sure, CARRIER)]);
        assert!(matches!(got, OtherOnAir::Measured(Seen { surely: true, fired: None, stamp, .. }) if stamp.wall_us == Some(sure)), "{got:?}");
        // of two that surely did, the one the rule fired on, whichever came first
        let other = 10 * SECOND + 100 * MS;
        for theirs in [[span(sure, CARRIER), span(other, CARRIER), steady(other, CARRIER)], [span(other, CARRIER), steady(other, CARRIER), span(sure, CARRIER)]] {
            let got = ask(&theirs);
            assert!(matches!(got, OtherOnAir::Fired(Seen { surely: true, stamp, .. }) if stamp.wall_us == Some(other)), "{got:?}");
        }
        // of two that only may have, the one the rule fired on
        let before = 10 * SECOND - 400 * MS;
        let got = ask(&[span(before, CARRIER), span(next, CARRIER), steady(next, CARRIER)]);
        assert!(matches!(got, OtherOnAir::Fired(Seen { surely: false, stamp, .. }) if stamp.wall_us == Some(next)), "{got:?}");
        // a window one microsecond too late to have shared any time is not looked at
        assert!(matches!(ask(&[span(10 * SECOND + 404_041, CARRIER)]), OtherOnAir::Measured(_)));
        assert_eq!(ask(&[span(10 * SECOND + 404_042, CARRIER)]), OtherOnAir::NothingThere);
    }

    #[test]
    fn a_sensor_whose_silence_says_nothing_is_not_one_that_found_nothing() {
        let elsewhere = span(30 * SECOND, CARRIER);
        // its floor in that band was outside its range during the stretch
        let range = Range { centre_khz: 5_800_000, width_khz: 20_000, gain: 1, unit: Unit::CentiDbfs, low_cdb: -11_000, high_cdb: -9_500 };
        let mut c = site();
        c.on_reception(1, &Change::Degraded(Outside { range, boot: 1, side: Side::Above, floor_cdb: -8_000, uncertainty_cdb: 100, since: at(5 * SECOND, 2_000), at: at(5 * SECOND, 2_000) }));
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::ReceptionDegraded);
        // a floor outside its range in another part of the band says nothing of this span
        let mut c = site();
        let far = Range { centre_khz: 5_850_000, ..range };
        c.on_reception(1, &Change::Degraded(Outside { range: far, boot: 1, side: Side::Above, floor_cdb: -8_000, uncertainty_cdb: 100, since: at(5 * SECOND, 2_000), at: at(5 * SECOND, 2_000) }));
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::NothingThere);
        // the unit said it dropped observations made between 9.5 s and 10.1 s
        let mut c = site();
        c.on_event(1, &Event::Dropped(Dropped { boot: 1, from_us: 9_500_000, until_us: 10_100_000, observations: 3, stamp: at(10_100_000, 2_000) }), |_| panic!());
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::RecordsMissing);
        // a window of its bursts around the stretch was missing a record: the record
        // may have been a span
        let mut c = site();
        let window = WindowRef { seq: 25, start_us: 10 * SECOND, length_us: WINDOW };
        let thin = WindowSummary { boot: 1, window, bursts: 9, groups: 0, unassigned: 9, detections: 0, set_aside: 0, gaps: Gaps { records_missing: 1, unit_dropped: false }, stamp: at(10 * SECOND, 2_000) };
        c.on_event(1, &Event::Window(thin), |_| panic!());
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::RecordsMissing);
        // (such a window of another time says nothing of this stretch)
        let mut c = site();
        let later = WindowSummary { window: WindowRef { seq: 75, start_us: 30 * SECOND, length_us: WINDOW }, stamp: at(30 * SECOND, 2_000), ..thin };
        c.on_event(1, &Event::Window(later), |_| panic!());
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::NothingThere);
        // its run of records began after the stretch
        let mut c = site();
        c.sensors[1].runs[0] = Some(Run { boot: 1, next_seq: 900, first: Some((10_200_000, 10_200_000)), after: None, last: 60 * SECOND, idle: Some(60 * SECOND) });
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::RecordsMissing);
        // it has not yet said, after the stretch, that it holds nothing back
        let mut c = site();
        c.sensors[1].runs[0] = Some(Run { boot: 1, next_seq: 900, first: Some((0, 0)), after: None, last: 60 * SECOND, idle: Some(10_402_040) });
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::RecordsMissing);
        let mut c = site();
        c.sensors[1].runs[0] = Some(Run { boot: 1, next_seq: 900, first: Some((0, 0)), after: None, last: 60 * SECOND, idle: Some(10_402_041) });
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::NothingThere);
        // nothing ever came from it; its clock was never set; it does not receive the band
        let c = Compare::<2, 4>::new(CONFIG, [BAND; 2]).unwrap();
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::NotReceiving);
        let mut c = site();
        c.sensors[1].timed = false;
        assert_eq!(ask_with(c, &[elsewhere]), OtherOnAir::NoCommonTime);
        for (band, covered) in [((5_797_000_000, 5_803_000_000), true), ((5_797_000_001, 5_803_000_000), false), ((5_797_000_000, 5_802_999_999), false)] {
            let mut c = site();
            c.sensors[1].band = band;
            assert_eq!(ask_with(c, &[]) != OtherOnAir::NotCovered, covered, "{band:?}");
        }
    }

    #[test]
    fn sensors_are_lined_up_on_one_clock_and_the_other_counts_as_none() {
        let on = |source| Stamp { source, ..at(10 * SECOND, 2_000) };
        for (node, source, lined_up) in [(false, Source::Sntp, true), (false, Source::Owner, true), (false, Source::Node, false), (true, Source::Node, true), (true, Source::Sntp, false)] {
            let mut c = Compare::<2, 4>::new(CONFIG, [BAND; 2]).unwrap();
            if node {
                c = c.on_node_time();
            }
            give(&mut c, 1, &[span_at(on(source), CARRIER, true), steady_at(on(source), CARRIER)]);
            give(&mut c, 0, &[span_at(on(source), CARRIER, true), steady_at(on(source), CARRIER)]);
            let mut out = Vec::new();
            c.finish_on_air(|x| out.push(x));
            let found: Vec<_> = out.iter().map(|x| matches!(x.others[1 - x.sensor], OtherOnAir::Fired(_))).collect();
            assert_eq!(found, [lined_up; 2], "{node} {source:?}");
            // what it dropped is placed on that clock, or nowhere
            c.on_event(0, &Event::Dropped(Dropped { boot: 1, from_us: 0, until_us: 9, observations: 1, stamp: on(source) }), |_| panic!());
            assert_eq!((c.sensors[0].dropped[0].is_some(), c.stats().unplaced), (lined_up, !lined_up as u64));
            // and so is when a record was written
            let time = sensor_ingest::UnitTime {
                mono_us: 5,
                wall_us: Some(10 * SECOND),
                uncertainty_us: Some(2_000),
                source: match source {
                    Source::Node => sensor_ingest::TimeSource::Node,
                    _ => sensor_ingest::TimeSource::Sntp,
                },
            };
            let header = sensor_ingest::Header { minor: 0, key_ref: 1, boot: 1, seq: 1, time };
            let record = sensor_ingest::Record { header, body: sensor_ingest::Body::Heartbeat(sensor_ingest::Heartbeat { dropped: 0, buffered: 0 }) };
            c.on_record(1, &sensor_ingest::Accepted { record, new_boot: false, raised: sensor_ingest::OpSet::EMPTY });
            assert_eq!(c.sensors[1].timed, lined_up);
        }
    }

    #[test]
    fn a_firing_with_no_common_time_is_compared_at_once_and_with_nothing() {
        let unset = Stamp { mono_us: 10 * SECOND, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None };
        let mut c = site();
        give(&mut c, 1, &[span(10 * SECOND, CARRIER), steady(10 * SECOND, CARRIER)]);
        give(&mut c, 0, &[span_at(unset, CARRIER, true), steady_at(unset, CARRIER)]);
        let mut out = Vec::new();
        c.tick_on_air(0, |x| out.push(x));
        assert_eq!(out.len(), 1, "there is nothing to wait for");
        assert_eq!((out[0].sensor, out[0].stamp, out[0].others), (0, unset, [OtherOnAir::Itself, OtherOnAir::NoCommonTime]));
        // and the other way round, the span without common time is not one that shared time
        c.finish_on_air(|x| out.push(x));
        assert_eq!((out.len(), out[1].sensor), (2, 1));
        assert_ne!(out[1].others[0], OtherOnAir::NothingThere);
        assert!(!matches!(out[1].others[0], OtherOnAir::Fired(_) | OtherOnAir::Measured(_)));
    }

    #[test]
    fn a_firing_is_compared_once_when_its_window_is_surely_over_and_the_others_had_time() {
        let mut c = site();
        give(&mut c, 0, &[span(10 * SECOND, CARRIER), steady(10 * SECOND, CARRIER), span(10 * SECOND, (5_840_000_000, 2_000_000))]);
        let mut out = Vec::new();
        // the window can have ended as late as 10.402041 s; the settle time is one second
        c.tick_on_air(11_402_040, |x| out.push(x));
        assert!(out.is_empty());
        c.tick_on_air(11_402_041, |x| out.push(x));
        assert_eq!(out.len(), 1);
        c.tick_on_air(60 * SECOND, |x| out.push(x));
        c.finish_on_air(|x| out.push(x));
        assert_eq!(out.len(), 1, "once, and a span no rule fired on is never compared");
        let stats = c.stats();
        assert_eq!((stats.spans, stats.on_air_firings, stats.on_air_compared, stats.on_air_unmatched, stats.on_air_not_compared), (2, 1, 1, 0, 0));
        assert_eq!((stats.windows, stats.firings, stats.compared), (0, 0, 0), "the counts for windows of bursts are their own");

        // a firing whose own span is not held is counted and not compared: another
        // window's, another band's, another boot's, or one a rule has fired on already
        let mut c = site();
        give(&mut c, 0, &[span(10 * SECOND, CARRIER), steady(10 * SECOND + 1, CARRIER), steady(10 * SECOND, (5_800_000_000, 6_002_000))]);
        let Event::Steady(mut other_boot) = steady(10 * SECOND, CARRIER) else { unreachable!() };
        other_boot.boot = 2;
        give(&mut c, 0, &[Event::Steady(other_boot)]);
        assert_eq!((c.stats().on_air_firings, c.stats().on_air_unmatched), (3, 3));
        give(&mut c, 0, &[steady(10 * SECOND, CARRIER), periodic(10 * SECOND, CARRIER)]);
        assert_eq!((c.stats().on_air_firings, c.stats().on_air_unmatched), (5, 4));
        c.finish_on_air(|x| out.push(x));
        assert_eq!((out.len(), out[1].rule), (2, STEADY));
        // a sensor this was not made for
        c.on_event(2, &span(10 * SECOND, CARRIER), |_| panic!());
        assert_eq!((c.stats().other_sensor, c.stats().spans), (1, 1));
    }

    #[test]
    fn what_is_no_longer_held_is_said_and_never_taken_for_nothing() {
        // Sensor 1 measured a span in every window from 0 s, far from the carrier. The
        // newest 32 are held: with 33, the one of the window at 0 s has gone.
        let far = (5_850_000_000, 2_000_000);
        let theirs = |n: u64| (0..n).map(|k| span(k * 400 * MS, far)).collect::<Vec<_>>();
        let asked_at = |c: Compare<2, 4>, start_us: u64| {
            let mut c = c;
            give(&mut c, 0, &[span(start_us, CARRIER), steady(start_us, CARRIER)]);
            let mut out = Vec::new();
            c.finish_on_air(|x| out.push(x));
            out[0].others[1]
        };
        let with = |n: u64| {
            let mut c = site();
            give(&mut c, 1, &theirs(n));
            c
        };
        assert_eq!(asked_at(with(32), 200 * MS), OtherOnAir::NothingThere);
        // that window can have ended as late as 0.402041 s: up to then a span is gone
        assert_eq!(with(33).sensors[1].spans_forgotten_until, 402_041);
        assert_eq!(with(33).stats().on_air_not_compared, 0, "no rule had fired on it: nothing was left to compare");
        assert_eq!(asked_at(with(33), 200 * MS), OtherOnAir::NotKept);
        assert_eq!(asked_at(with(33), 404_041), OtherOnAir::NotKept);
        assert_eq!(asked_at(with(33), 404_042), OtherOnAir::NothingThere);
        // a span with no common time that makes room leaves nothing to be sure of
        let mut c = site();
        give(&mut c, 1, &[span_at(Stamp { mono_us: 0, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None }, far, true)]);
        give(&mut c, 1, &theirs(32));
        assert_eq!((c.sensors[1].spans_forgotten_until, asked_at(c, 20 * SECOND)), (u64::MAX, OtherOnAir::NotKept));

        // Windows of bursts that were let go do not count against a span...
        let mut c = with(1);
        c.sensors[1].forgotten_until = 30 * SECOND;
        assert_eq!(asked_at(c, 10 * SECOND), OtherOnAir::NothingThere);
        // ...and what it said of dropped observations and of its floor does: the fifth
        // report of dropped observations takes the place of the first, which ended at 12 s
        let mut c = with(1);
        for k in 0..5u64 {
            let until = (12 + k) * SECOND;
            c.on_event(1, &Event::Dropped(Dropped { boot: 1, from_us: until - 100 * MS, until_us: until, observations: 1, stamp: at(until, 0) }), |_| panic!());
        }
        assert_eq!((c.sensors[1].said_forgotten_until, asked_at(c, 10 * SECOND)), (12 * SECOND, OtherOnAir::NotKept));
        // four bands whose floor was outside its range until 12 s, and a fifth that
        // takes the place of one of them
        let mut c = with(1);
        for n in 0..5u32 {
            let range = Range { centre_khz: 5_730_000 + n * 2_000, width_khz: 1_000, gain: 1, unit: Unit::CentiDbfs, low_cdb: -11_000, high_cdb: -9_500 };
            c.on_reception(1, &Change::Degraded(Outside { range, boot: 1, side: Side::Above, floor_cdb: -8_000, uncertainty_cdb: 100, since: at(SECOND, 0), at: at(SECOND, 0) }));
            if n < 4 {
                c.on_reception(1, &Change::Restored(crate::reception::Restored { range, boot: 1, floor_cdb: -10_400, since: at(12 * SECOND, 0), at: at(12 * SECOND, 0), lasted_us: None }));
            }
        }
        assert_eq!((c.sensors[1].said_forgotten_until, asked_at(c, 10 * SECOND)), (12 * SECOND, OtherOnAir::NotKept));
        // five bands with the floor outside its range, where four are held
        let mut c = with(1);
        for n in 0..5u32 {
            let range = Range { centre_khz: 5_730_000 + n * 2_000, width_khz: 1_000, gain: 1, unit: Unit::CentiDbfs, low_cdb: -11_000, high_cdb: -9_500 };
            c.on_reception(1, &Change::Degraded(Outside { range, boot: 1, side: Side::Above, floor_cdb: -8_000, uncertainty_cdb: 100, since: at(30 * SECOND, 0), at: at(30 * SECOND, 0) }));
        }
        assert_eq!((c.sensors[1].said_forgotten_until, asked_at(c, 10 * SECOND)), (u64::MAX, OtherOnAir::NotKept));

        // A firing whose span has to make room before it is compared is counted.
        let mut c = site();
        give(&mut c, 0, &[span(0, CARRIER), steady(0, CARRIER)]);
        give(&mut c, 0, &theirs(32)[1..]);
        assert_eq!(c.stats().on_air_not_compared, 0);
        give(&mut c, 0, &[span(40 * SECOND, far)]);
        assert_eq!(c.stats().on_air_not_compared, 1);
        c.finish_on_air(|_| panic!("it is gone"));
    }

    #[test]
    fn the_counts_of_a_comparison_tell_fired_measured_and_nothing_apart() {
        let seen = Seen { boot: 1, low_hz: 1, high_hz: 2, stamp: at(0, 0), followed: true, fired: None, surely: true };
        let others = [OtherOnAir::Itself, OtherOnAir::Fired(seen), OtherOnAir::Measured(seen), OtherOnAir::NothingThere, OtherOnAir::NoSpans, OtherOnAir::RecordsMissing, OtherOnAir::NotKept, OtherOnAir::NothingThere];
        let c = OnAirCompared { sensor: 0, boot: 1, rule: STEADY, low_hz: 1, high_hz: 2, stamp: at(0, 0), window_us: WINDOW, others };
        assert_eq!((c.fired_at(), c.measured_at(), c.looked_and_found_nothing()), (2, 3, 2));
    }
}
