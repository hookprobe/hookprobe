// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What several sensors reported of one stretch of time, side by side.
//!
//! A [`Path`](crate::Path) is one sensor's. When a rule fires on one sensor's bursts,
//! the next question is what the other sensors of the site have for the same stretch,
//! and that question has more answers than yes and no. A [`Compare`] keeps the last
//! windows, firings and gaps of each sensor and answers it for every firing:
//!
//! | The other sensor | Meaning |
//! |---|---|
//! | [`Other::Heard`] | It fired the same rule with matching settings in a window that can have shared time with this one |
//! | [`Other::NothingMatching`] | It was receiving for the whole stretch, nothing of what it sent is missing, its floor was not said to be outside its range, and it reported no matching firing |
//! | [`Other::ReceptionDegraded`] | Its noise floor in that band was outside its range during the stretch ([`reception`](crate::reception)) |
//! | [`Other::RecordsMissing`] | A record of its was lost, or it said it dropped observations, in or around the stretch |
//! | [`Other::NotReceiving`] | Nothing came from it around the stretch |
//! | [`Other::NotCovered`] | It does not receive that band |
//! | [`Other::NoCommonTime`] | Its clock, or this sensor's, was not set: the two stretches cannot be laid side by side |
//! | [`Other::NotKept`] | This module no longer holds what it said of the stretch |
//!
//! Only the second is a sensor that listened and did not hear. Every other answer but
//! the first says why its silence says nothing.
//!
//! # Time
//!
//! Each sensor cuts time into windows on its own clock, so two sensors' windows do not
//! line up. A window's start is known in common time to within a bound
//! ([`Stamp`]); its end to within that bound and what the unit's
//! oscillator can have mismeasured of the window's length. Two windows **can have
//! shared time** when the stretches they may have covered meet, and **surely shared
//! time** when the stretches they certainly covered do. A match of the first kind and
//! not the second is reported as such ([`Match::surely`]).
//!
//! All of it rests on the bounds the units state. A unit whose clock is further off
//! than it says gives a wrong answer here, and nothing in this module can tell.
//!
//! # What it is not
//!
//! - **Not one transmitter.** Two sensors that fire the same rule with matching
//!   settings at the same time have not thereby heard the same emitter: two emitters
//!   with the same settings, one near each, give the same account. This lays reports
//!   side by side and proposes nothing. A hypothesis is `rf-correlate`'s to form, an
//!   assessment the rule path's.
//! - **Not a position.** No bearing, no range, no time difference of arrival: a window
//!   is 400 ms long and the bounds are milliseconds.
//! - **Not a judgement of independence.** Two units behind one antenna are two rows
//!   here. Whether two supports are independent is the site's to know.
//! - **Not the alert, and not called by the kernel.**
//!
//! Every error it can make by forgetting, by a record arriving late or by a clock not
//! set goes towards "its silence says nothing", never towards "it listened and did not
//! hear".
//!
//! # What stays on air
//!
//! The rules for what stays on air fire on a span of the band a unit measured, not on
//! a window of bursts, and the question for the other sensors is a little different:
//! did they measure anything there? The same events, records and reception changes
//! answer it ([`OnAirCompared`], [`OtherOnAir`]; [`Compare::tick_on_air`]).

mod on_air;

pub use on_air::{OnAirCompared, OtherOnAir, Seen, SPANS_KEPT};

use crate::reception::Change;
use crate::{drift_over, Dropped, Event, Gaps, Scale, Stamp, WindowRef, WindowSummary};
use rf_evidence::RuleRef;
use sensor_ingest::{Accepted, Body, TimeSource};

/// Firings kept for one window. A window with more has the rest counted and not compared.
pub const MAX_FIRINGS: usize = 4;
/// Runs of record numbers, stretches of dropped observations and degraded bands kept
/// for each sensor.
pub const KEPT: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Two packet intervals no further apart than this are the same setting.
    pub interval_tolerance_us: u32,
    /// A firing is compared once the caller's clock is this far past the latest moment
    /// its window can have ended: the other sensors' records need time to arrive.
    pub settle_us: u64,
    /// The oscillator figure the paths were told.
    pub drift_ppm: u32,
}

/// The other sensor's matching firing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub boot: u32,
    pub window: WindowRef,
    pub interval_us: u32,
    /// The two windows certainly shared time. `false`: they can have, as far as the
    /// bounds allow saying.
    pub surely: bool,
    /// What was known to be missing from the other sensor's window.
    pub gaps: Gaps,
}

/// What another sensor has for the stretch of a firing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Other {
    /// The sensor the firing is from.
    Itself,
    Heard(Match),
    NothingMatching,
    ReceptionDegraded,
    RecordsMissing,
    NotReceiving,
    NotCovered,
    NoCommonTime,
    NotKept,
}

/// One firing, with what every sensor of the site has for its window's stretch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Compared<const S: usize> {
    /// The sensor that fired, as the caller numbers them.
    pub sensor: usize,
    pub boot: u32,
    pub window: WindowRef,
    pub rule: RuleRef,
    pub interval_us: u32,
    pub low_hz: u64,
    pub high_hz: u64,
    /// The window's start in common time.
    pub stamp: Stamp,
    /// What was known to be missing from this sensor's own window.
    pub gaps: Gaps,
    pub others: [Other; S],
}

impl<const S: usize> Compared<S> {
    /// Sensors that fired this rule with these settings for the stretch, this one included.
    pub fn heard_by(&self) -> usize {
        1 + self.others.iter().filter(|o| matches!(o, Other::Heard(_))).count()
    }

    /// Sensors that were receiving the whole stretch, whole, and reported no matching firing.
    pub fn listened_and_did_not(&self) -> usize {
        self.others.iter().filter(|o| matches!(o, Other::NothingMatching)).count()
    }
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub windows: u64,
    pub firings: u64,
    /// Firings of a window that already held [`MAX_FIRINGS`].
    pub firings_not_kept: u64,
    pub compared: u64,
    /// Firings compared before their time because their window had to make room.
    pub compared_early: u64,
    /// Records whose number was below one already seen: not used.
    pub late_records: u64,
    /// Reports of dropped observations from a unit whose clock was not set: not placed.
    pub unplaced: u64,
    /// Calls that named a sensor this was not made for.
    pub other_sensor: u64,
    /// Spans taken.
    pub spans: u64,
    /// Firings of a rule for what stays on air.
    pub on_air_firings: u64,
    /// Such firings whose own span was not held, so that they were not compared.
    pub on_air_unmatched: u64,
    pub on_air_compared: u64,
    /// Such firings whose span had to make room before they were compared.
    pub on_air_not_compared: u64,
}

/// When a moment can have been, on the clock the sensors are lined up by.
fn on_scale(stamp: &Stamp, scale: Scale) -> Option<evidence_time::Interval> {
    stamp.interval().filter(|_| stamp.source.scale() == Some(scale))
}

/// A stretch of common time whose ends are each known to within a bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stretch {
    earliest_start: u64,
    latest_start: u64,
    earliest_end: u64,
    latest_end: u64,
}

impl Stretch {
    /// The stretch of `length_us` of the unit's clock from `start`. `None` when the
    /// start has no estimate or no bound.
    fn of(start: &Stamp, length_us: u64, drift_ppm: u32) -> Option<Self> {
        let i = start.interval()?;
        let wall = start.wall_us?;
        let end = wall.saturating_add(length_us);
        let end_bound = start.uncertainty_us.saturating_add(drift_over(length_us, drift_ppm));
        Some(Stretch { earliest_start: i.earliest_us, latest_start: i.latest_us, earliest_end: end.saturating_sub(end_bound), latest_end: end.saturating_add(end_bound) })
    }

    /// The stretches the two may have covered meet.
    fn may_share(&self, o: &Stretch) -> bool {
        self.earliest_start <= o.latest_end && o.earliest_start <= self.latest_end
    }

    /// The stretches the two certainly covered meet.
    fn surely_share(&self, o: &Stretch) -> bool {
        self.latest_start < o.earliest_end && o.latest_start < self.earliest_end
    }

    /// It may have covered a moment of `from ..= until`.
    fn may_touch(&self, from: u64, until: u64) -> bool {
        self.earliest_start <= until && from <= self.latest_end
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Said {
    rule: RuleRef,
    interval_us: u32,
    low_hz: u64,
    high_hz: u64,
}

#[derive(Debug, Clone, Copy)]
struct Heard {
    boot: u32,
    window: WindowRef,
    stamp: Stamp,
    stretch: Option<Stretch>,
    gaps: Gaps,
    said: [Option<Said>; MAX_FIRINGS],
    /// Its firings have been compared.
    done: bool,
}

/// Record numbers that followed each other with none passed over.
#[derive(Debug, Clone, Copy)]
struct Run {
    boot: u32,
    next_seq: u64,
    /// When its first record with a set clock can have been written: earliest, latest.
    /// A run that follows another of the same boot begins, for the earliest, where that
    /// one ended: the numbers passed over between the two were written in between.
    first: Option<(u64, u64)>,
    /// Where the run before it ended, if that was in the same boot.
    after: Option<u64>,
    /// The latest moment any of its records can have been written.
    last: u64,
    /// The earliest moment its newest heartbeat that held nothing back can have been
    /// written. A unit sends its oldest observation first, so all it observed before
    /// that moment had left it, and with no number passed over, had arrived.
    idle: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct Degraded {
    low_hz: u64,
    high_hz: u64,
    from: u64,
    /// `None` while it stands.
    until: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct Sensor<const W: usize> {
    /// The band it receives, Hz, both ends included.
    band: (u64, u64),
    windows: [Option<Heard>; W],
    next_window: usize,
    /// Firings of the window that has not ended yet.
    pending: [Option<Said>; MAX_FIRINGS],
    runs: [Option<Run>; KEPT],
    next_run: usize,
    /// Stretches of common time the unit said it dropped observations in.
    dropped: [Option<(u64, u64)>; KEPT],
    next_dropped: usize,
    degraded: [Option<Degraded>; KEPT],
    /// Up to this moment of common time something this sensor said is no longer held.
    forgotten_until: u64,
    /// The same, for what it said of dropped observations and of its floor alone: the
    /// windows of bursts that were let go do not count against a span.
    said_forgotten_until: u64,
    /// A record with a set clock has been seen.
    timed: bool,
    /// The spans it measured, the newest [`SPANS_KEPT`].
    spans: [Option<on_air::Measured>; SPANS_KEPT],
    next_span: usize,
    /// Up to this moment a span it measured is no longer held.
    spans_forgotten_until: u64,
    /// It has sent a span at some time: it measures what stays on air.
    measures: bool,
}

/// `S` sensors, the last `W` windows of each.
#[derive(Debug, Clone)]
pub struct Compare<const S: usize, const W: usize> {
    cfg: Config,
    scale: Scale,
    sensors: [Sensor<W>; S],
    stats: Stats,
}

impl<const S: usize, const W: usize> Compare<S, W> {
    /// `bands[i]` is the band sensor `i` receives, Hz, both ends included. `None` for
    /// fewer than two sensors, no window kept, a band whose ends are the wrong way
    /// round, or an oscillator figure `evidence-time` does not take.
    pub fn new(cfg: Config, bands: [(u64, u64); S]) -> Option<Self> {
        if S < 2 || W == 0 || cfg.drift_ppm > evidence_time::MAX_DRIFT_PPM || bands.iter().any(|b| b.0 > b.1) {
            return None;
        }
        let sensors = bands.map(|band| Sensor {
            band,
            windows: [None; W],
            next_window: 0,
            pending: [None; MAX_FIRINGS],
            runs: [None; KEPT],
            next_run: 0,
            dropped: [None; KEPT],
            next_dropped: 0,
            degraded: [None; KEPT],
            forgotten_until: 0,
            said_forgotten_until: 0,
            timed: false,
            spans: [None; SPANS_KEPT],
            next_span: 0,
            spans_forgotten_until: 0,
            measures: false,
        });
        Some(Compare { cfg, scale: Scale::Common, sensors, stats: Stats::default() })
    }

    /// To line the sensors up on their node's own clock and not on common time, with paths
    /// that are on it too ([`crate::Path::on_node_time`]). Times handed to [`Compare::tick`]
    /// are then that clock's. Nothing here mixes the two: a time on the other one counts as
    /// none.
    pub fn on_node_time(mut self) -> Self {
        self.scale = Scale::Node;
        self
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Every record the table took from sensor `sensor`, of any kind: its number and its
    /// time say when the sensor was heard from and whether anything it sent is missing.
    pub fn on_record(&mut self, sensor: usize, accepted: &Accepted<'_>) {
        let Some(s) = self.sensors.get_mut(sensor) else {
            self.stats.other_sensor += 1;
            return;
        };
        let h = accepted.record.header;
        // the reader gives a wall time exactly when the unit named a source for it
        let when = match (h.time.wall_us, h.time.uncertainty_us) {
            (Some(wall), Some(bound)) if (h.time.source == TimeSource::Node) == (self.scale == Scale::Node) => Some((wall.saturating_sub(bound as u64), wall.saturating_add(bound as u64))),
            _ => None,
        };
        s.timed |= when.is_some();
        // A unit that says it holds observations back has not sent all it has: what it
        // has for a stretch is whole only once it says it holds nothing.
        let idle = matches!(accepted.record.body, Body::Heartbeat(hb) if hb.buffered == 0);
        let idle_at = when.filter(|_| idle).map(|w| w.0);
        let current = s.runs[(s.next_run + KEPT - 1) % KEPT].as_mut().filter(|r| r.boot == h.boot);
        match current {
            Some(run) if h.seq == run.next_seq => {
                run.next_seq = h.seq.saturating_add(1);
                if let Some((earliest, latest)) = when {
                    run.first.get_or_insert((run.after.map_or(earliest, |a| a.min(earliest)), latest));
                    run.last = run.last.max(latest);
                }
                run.idle = idle_at.or(run.idle);
            }
            Some(run) if h.seq < run.next_seq => self.stats.late_records += 1,
            other => {
                // a number was passed over, or the unit started again
                let after = other.map(|before| before.last);
                let first = when.map(|w| (after.map_or(w.0, |a| a.min(w.0)), w.1));
                s.runs[s.next_run] = Some(Run { boot: h.boot, next_seq: h.seq.saturating_add(1), first, after, last: when.map_or(0, |w| w.1), idle: idle_at });
                s.next_run = (s.next_run + 1) % KEPT;
            }
        }
    }

    /// A change the reception watch of sensor `sensor` reported.
    pub fn on_reception(&mut self, sensor: usize, change: &Change) {
        let Some(s) = self.sensors.get_mut(sensor) else {
            self.stats.other_sensor += 1;
            return;
        };
        let band = |r: &crate::reception::Range| {
            let (centre, half) = (r.centre_khz as u64 * 1_000, r.width_khz as u64 * 500);
            (centre.saturating_sub(half), centre.saturating_add(half))
        };
        match change {
            Change::Degraded(d) => {
                let (low_hz, high_hz) = band(&d.range);
                // with no bound on when it began, it is taken to have stood from the start
                let from = on_scale(&d.since, self.scale).map_or(0, |i| i.earliest_us);
                let entry = Degraded { low_hz, high_hz, from, until: None };
                // a place that is free, else one whose stretch is over, the oldest first
                let place = s.degraded.iter().position(|e| e.is_none()).or_else(|| {
                    let over = s.degraded.iter().enumerate().filter_map(|(i, e)| e.and_then(|e| e.until).map(|u| (u, i))).min();
                    over.map(|(until, i)| {
                        s.forgotten_until = s.forgotten_until.max(until);
                        s.said_forgotten_until = s.said_forgotten_until.max(until);
                        i
                    })
                });
                match place {
                    Some(i) => s.degraded[i] = Some(entry),
                    // every place holds a band still degraded: nothing more can be held,
                    // and from here on this sensor's silence says nothing
                    None => (s.forgotten_until, s.said_forgotten_until) = (u64::MAX, u64::MAX),
                }
            }
            Change::Restored(r) => {
                let (low_hz, high_hz) = band(&r.range);
                // with no bound on when it ended, it is taken to stand
                let until = on_scale(&r.since, self.scale).map(|i| i.latest_us);
                for e in s.degraded.iter_mut().flatten().filter(|e| e.until.is_none() && (e.low_hz, e.high_hz) == (low_hz, high_hz)) {
                    e.until = until;
                }
            }
        }
    }

    /// One event of the path of sensor `sensor`. `sink` is called for firings that had
    /// to be compared before their time, to make room.
    pub fn on_event(&mut self, sensor: usize, event: &Event, mut sink: impl FnMut(Compared<S>)) {
        if sensor >= S {
            self.stats.other_sensor += 1;
            return;
        }
        match event {
            Event::Detection(f) => {
                self.stats.firings += 1;
                let Some(emitter) = f.detection.evidence.emitter else { return };
                let said = Said { rule: emitter.rule, interval_us: f.detection.group.interval_us, low_hz: f.detection.group.low_hz, high_hz: f.detection.group.high_hz };
                match self.sensors[sensor].pending.iter_mut().find(|p| p.is_none()) {
                    Some(place) => *place = Some(said),
                    None => self.stats.firings_not_kept += 1,
                }
            }
            Event::Window(w) => self.window(sensor, w, &mut sink),
            Event::Dropped(d) => self.dropped(sensor, d),
            // what stays on air is kept here and compared by `tick_on_air`
            Event::Span(_) | Event::Steady(_) | Event::Periodic(_) => self.on_air_event(sensor, event),
            Event::Broadcast(_) | Event::Band(_) | Event::Floor(_) => {}
        }
    }

    fn window(&mut self, sensor: usize, w: &WindowSummary, sink: &mut impl FnMut(Compared<S>)) {
        self.stats.windows += 1;
        let at = self.sensors[sensor].next_window;
        // the window that makes room is compared now, with what is known
        if self.sensors[sensor].windows[at].is_some_and(|old| !old.done) {
            let before = self.stats.compared;
            self.settle(sensor, at, sink);
            self.stats.compared_early += self.stats.compared - before;
        }
        let s = &mut self.sensors[sensor];
        if let Some(old) = s.windows[at] {
            s.forgotten_until = s.forgotten_until.max(old.stretch.map_or(u64::MAX, |x| x.latest_end));
        }
        let said = core::mem::replace(&mut s.pending, [None; MAX_FIRINGS]);
        let stretch = Stretch::of(&w.stamp, w.window.length_us as u64, self.cfg.drift_ppm).filter(|_| w.stamp.source.scale() == Some(self.scale));
        s.windows[at] = Some(Heard { boot: w.boot, window: w.window, stamp: w.stamp, stretch, gaps: w.gaps, said, done: said.iter().all(|x| x.is_none()) });
        s.next_window = (at + 1) % W;
        // with no common time there is nothing to wait for
        if stretch.is_none() {
            self.settle(sensor, at, sink);
        }
    }

    fn dropped(&mut self, sensor: usize, d: &Dropped) {
        let s = &mut self.sensors[sensor];
        let Some(until) = on_scale(&d.stamp, self.scale) else {
            self.stats.unplaced += 1;
            return;
        };
        let length = d.until_us.saturating_sub(d.from_us);
        let from = until.earliest_us.saturating_sub(length).saturating_sub(drift_over(length, self.cfg.drift_ppm));
        if let Some((_, old_until)) = s.dropped[s.next_dropped] {
            s.forgotten_until = s.forgotten_until.max(old_until);
            s.said_forgotten_until = s.said_forgotten_until.max(old_until);
        }
        s.dropped[s.next_dropped] = Some((from, until.latest_us));
        s.next_dropped = (s.next_dropped + 1) % KEPT;
    }

    /// Compare every firing whose window can no longer be going on at `now_us` of the
    /// caller's clock, less the settle time.
    pub fn tick(&mut self, now_us: u64, mut sink: impl FnMut(Compared<S>)) {
        for sensor in 0..S {
            for at in 0..W {
                let due = self.sensors[sensor].windows[at].is_some_and(|h| !h.done && h.stretch.is_some_and(|x| x.latest_end.saturating_add(self.cfg.settle_us) <= now_us));
                if due {
                    self.settle(sensor, at, &mut sink);
                }
            }
        }
    }

    /// Compare every firing still waiting, as at the end of a run.
    pub fn finish(&mut self, mut sink: impl FnMut(Compared<S>)) {
        for sensor in 0..S {
            for at in 0..W {
                self.settle(sensor, at, &mut sink);
            }
        }
    }

    fn settle(&mut self, sensor: usize, at: usize, sink: &mut impl FnMut(Compared<S>)) {
        let Some(h) = self.sensors[sensor].windows[at].filter(|h| !h.done) else { return };
        for said in h.said.iter().flatten() {
            let mut others = [Other::Itself; S];
            for (other, verdict) in others.iter_mut().enumerate() {
                if other != sensor {
                    *verdict = self.other(&h, said, &self.sensors[other]);
                }
            }
            self.stats.compared += 1;
            sink(Compared {
                sensor,
                boot: h.boot,
                window: h.window,
                rule: said.rule,
                interval_us: said.interval_us,
                low_hz: said.low_hz,
                high_hz: said.high_hz,
                stamp: h.stamp,
                gaps: h.gaps,
                others,
            });
        }
        if let Some(h) = self.sensors[sensor].windows[at].as_mut() {
            h.done = true;
        }
    }

    /// What `o` has for the stretch of `h`, in which `said` fired.
    fn other(&self, h: &Heard, said: &Said, o: &Sensor<W>) -> Other {
        if !(o.band.0 <= said.low_hz && said.high_hz <= o.band.1) {
            return Other::NotCovered;
        }
        let Some(p) = h.stretch else { return Other::NoCommonTime };

        // a matching firing, one whose window surely shared time before one that may have
        let mut found: Option<Match> = None;
        let mut thinned = false;
        for v in o.windows.iter().flatten() {
            let Some(q) = v.stretch.filter(|q| p.may_share(q)) else { continue };
            thinned |= v.gaps.any();
            let alike = |g: &&Said| g.rule == said.rule && g.interval_us.abs_diff(said.interval_us) <= self.cfg.interval_tolerance_us && g.low_hz <= said.high_hz && said.low_hz <= g.high_hz;
            if let Some(g) = v.said.iter().flatten().find(alike) {
                let m = Match { boot: v.boot, window: v.window, interval_us: g.interval_us, surely: p.surely_share(&q), gaps: v.gaps };
                if m.surely || found.is_none() {
                    found = Some(m);
                }
            }
        }
        if let Some(m) = found {
            return Other::Heard(m);
        }
        self.silence(&p, (said.low_hz, said.high_hz), o, o.forgotten_until, thinned)
    }

    /// `o` has nothing for the stretch `p` in `band`: is its silence worth anything?
    /// [`Other::NothingMatching`] if it is. `forgotten_until` is the moment up to which
    /// something that could have answered is no longer held; `thinned`, that a window
    /// of its bursts around the stretch was known to be missing something.
    fn silence(&self, p: &Stretch, band: (u64, u64), o: &Sensor<W>, forgotten_until: u64, thinned: bool) -> Other {
        if o.runs.iter().all(|r| r.is_none()) {
            return Other::NotReceiving;
        }
        if !o.timed {
            return Other::NoCommonTime;
        }
        if forgotten_until >= p.earliest_start {
            return Other::NotKept;
        }
        let in_band = |d: &&Degraded| d.low_hz <= band.1 && band.0 <= d.high_hz;
        if o.degraded.iter().flatten().filter(in_band).any(|d| p.may_touch(d.from, d.until.unwrap_or(u64::MAX))) {
            return Other::ReceptionDegraded;
        }
        if thinned || o.dropped.iter().flatten().any(|(from, until)| p.may_touch(*from, *until)) {
            return Other::RecordsMissing;
        }
        // One run of record numbers, begun for sure before the stretch, in which the unit
        // said for sure after the stretch that it held nothing back: the sensor was
        // there, and all it had for the stretch arrived.
        let timed = || o.runs.iter().flatten().filter_map(|r| r.first.map(|f| (f, r)));
        if timed().any(|(first, r)| first.1 <= p.earliest_start && r.idle.is_some_and(|idle| idle >= p.latest_end)) {
            return Other::NothingMatching;
        }
        if timed().any(|(first, r)| p.may_touch(first.0, r.last)) {
            return Other::RecordsMissing;
        }
        Other::NotReceiving
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reception::{Degraded as Outside, Range, Restored, Side};
    use crate::{Source, Unit, UNBOUNDED};

    const MS: u64 = 1_000;
    const SECOND: u64 = 1_000_000;
    const RULE: RuleRef = RuleRef { name: "a-rule", version: 1 };
    const CONFIG: Config = Config { interval_tolerance_us: 100, settle_us: SECOND, drift_ppm: 100 };

    fn at(wall_us: u64, bound_us: u64) -> Stamp {
        Stamp { mono_us: wall_us, wall_us: Some(wall_us), uncertainty_us: bound_us, source: Source::Sntp }
    }

    fn said(interval_us: u32, low_hz: u64, high_hz: u64) -> Said {
        Said { rule: RULE, interval_us, low_hz, high_hz }
    }

    /// A window of 400 ms that began at `start_us` of common time, known to 2 ms.
    fn heard(start_us: u64, firings: &[Said], gaps: Gaps) -> Heard {
        let mut said = [None; MAX_FIRINGS];
        for (place, s) in said.iter_mut().zip(firings) {
            *place = Some(*s);
        }
        let window = WindowRef { seq: (start_us / 400_000) as u32, start_us, length_us: 400_000 };
        let stamp = at(start_us, 2_000);
        Heard { boot: 1, window, stamp, stretch: Stretch::of(&stamp, 400_000, 100), gaps, said, done: false }
    }

    const WHOLE: Gaps = Gaps { records_missing: 0, unit_dropped: false };

    /// Two sensors on 868 to 876 MHz. Sensor 1 has been there since the start and said
    /// at 60 s that it held nothing back.
    fn site() -> Compare<2, 4> {
        let mut c = Compare::<2, 4>::new(CONFIG, [(868_000_000, 876_000_000); 2]).unwrap();
        c.sensors[1].runs[0] = Some(Run { boot: 1, next_seq: 900, first: Some((0, 0)), after: None, last: 60 * SECOND, idle: Some(60 * SECOND) });
        c.sensors[1].timed = true;
        c
    }

    /// What sensor 1 has for a firing of `mine` in sensor 0's window that began at 10 s.
    fn ask(c: &Compare<2, 4>, mine: Said) -> Other {
        c.other(&heard(10 * SECOND, &[mine], WHOLE), &mine, &c.sensors[1])
    }

    #[test]
    fn a_stretch_has_four_edges_and_two_ways_to_share_time() {
        let x = Stretch::of(&at(10 * SECOND, 2_000), 400_000, 100).unwrap();
        // the end is known less well than the start, by what the oscillator can have
        // mismeasured of 400 ms: 41 µs at 100 ppm, rounded up
        assert_eq!(x, Stretch { earliest_start: 9_998_000, latest_start: 10_002_000, earliest_end: 10_397_959, latest_end: 10_402_041 });
        assert_eq!(Stretch::of(&Stamp { wall_us: None, ..at(0, 0) }, 400_000, 100), None);
        assert_eq!(Stretch::of(&at(0, UNBOUNDED), 400_000, 100), None);
        let from = |start_us: u64| Stretch::of(&at(start_us, 2_000), 400_000, 100).unwrap();
        // the next window of the same grid may have shared time (the bounds overlap) and
        // did not surely
        assert_eq!((x.may_share(&from(10_400_000)), x.surely_share(&from(10_400_000))), (true, false));
        assert_eq!((x.may_share(&from(10_404_041)), x.may_share(&from(10_404_042))), (true, false));
        assert_eq!((x.surely_share(&from(10_395_958)), x.surely_share(&from(10_395_959))), (true, false));
        assert!(from(10_395_958).surely_share(&x) && !from(10_395_959).surely_share(&x) && from(10_404_041).may_share(&x) && !from(10_404_042).may_share(&x));
        assert_eq!((x.may_touch(0, 9_998_000), x.may_touch(0, 9_997_999), x.may_touch(10_402_041, u64::MAX), x.may_touch(10_402_042, u64::MAX)), (true, false, true, false));
        // near the end of the range nothing wraps
        let last = Stretch::of(&at(u64::MAX - 10, 2_000), 400_000, 100).unwrap();
        assert_eq!((last.latest_start, last.latest_end), (u64::MAX, u64::MAX));
    }

    #[test]
    fn a_match_is_the_same_rule_a_like_interval_and_bands_that_meet() {
        let mine = said(4_000, 870_000_000, 871_000_000);
        let with = |theirs: Said| {
            let mut c = site();
            c.sensors[1].windows[0] = Some(heard(10 * SECOND + 137 * MS, &[theirs], WHOLE));
            ask(&c, mine)
        };
        assert!(matches!(with(mine), Other::Heard(Match { surely: true, interval_us: 4_000, .. })));
        assert_eq!(with(Said { rule: RuleRef { name: "another-rule", version: 1 }, ..mine }), Other::NothingMatching);
        assert_eq!(with(Said { rule: RuleRef { name: "a-rule", version: 2 }, ..mine }), Other::NothingMatching);
        // intervals 100 µs apart are the same setting, 101 are not, either way
        for (interval_us, same) in [(4_100, true), (4_101, false), (3_900, true), (3_899, false)] {
            assert_eq!(matches!(with(said(interval_us, 870_000_000, 871_000_000)), Other::Heard(_)), same, "{interval_us}");
        }
        // bands that meet in one frequency are enough; one hertz apart is not
        for (low_hz, high_hz, same) in [(871_000_000, 872_000_000, true), (871_000_001, 872_000_000, false), (869_000_000, 870_000_000, true), (869_000_000, 869_999_999, false)] {
            assert_eq!(matches!(with(said(4_000, low_hz, high_hz)), Other::Heard(_)), same, "{low_hz}");
        }
        // the second firing of a window can be the match, and the match says what the
        // other window was missing
        let mut c = site();
        let thin = Gaps { records_missing: 2, unit_dropped: false };
        c.sensors[1].windows[0] = Some(heard(10 * SECOND, &[said(9_000, 870_000_000, 871_000_000), mine], thin));
        assert!(matches!(ask(&c, mine), Other::Heard(Match { gaps, .. }) if gaps == thin));
        // a window that surely shared time is taken before one that only may have
        let mut c = site();
        c.sensors[1].windows[0] = Some(heard(10 * SECOND + 400 * MS, &[mine], WHOLE));
        assert!(matches!(ask(&c, mine), Other::Heard(Match { surely: false, .. })));
        c.sensors[1].windows[1] = Some(heard(10 * SECOND + 200 * MS, &[mine], WHOLE));
        c.sensors[1].windows[2] = Some(heard(10 * SECOND - 400 * MS, &[mine], WHOLE));
        assert!(matches!(ask(&c, mine), Other::Heard(Match { surely: true, window, .. }) if window.start_us == 10 * SECOND + 200 * MS));
        // a window of another time is not looked at
        let mut c = site();
        c.sensors[1].windows[0] = Some(heard(11 * SECOND, &[mine], WHOLE));
        assert_eq!(ask(&c, mine), Other::NothingMatching);
    }

    #[test]
    fn a_window_of_the_other_sensor_that_was_thinned_makes_its_silence_say_nothing() {
        let mine = said(4_000, 870_000_000, 871_000_000);
        let other = said(9_000, 870_000_000, 871_000_000);
        for (gaps, whole) in [(WHOLE, true), (Gaps { records_missing: 1, unit_dropped: false }, false), (Gaps { records_missing: 0, unit_dropped: true }, false)] {
            let mut c = site();
            c.sensors[1].windows[0] = Some(heard(10 * SECOND + 100 * MS, &[other], gaps));
            assert_eq!(ask(&c, mine), if whole { Other::NothingMatching } else { Other::RecordsMissing });
            // a thinned window of another time changes nothing
            let mut c = site();
            c.sensors[1].windows[0] = Some(heard(12 * SECOND, &[other], gaps));
            assert_eq!(ask(&c, mine), Other::NothingMatching);
        }
    }

    #[test]
    fn a_floor_outside_its_range_counts_for_its_band_and_its_time_only() {
        // 869.5 to 870.5 MHz
        let range = Range { centre_khz: 870_000, width_khz: 1_000, gain: 1, unit: Unit::CentiDbfs, low_cdb: -11_000, high_cdb: -9_500 };
        let outside = |since_us: u64| Change::Degraded(Outside { range, boot: 1, side: Side::Above, floor_cdb: -8_000, uncertainty_cdb: 100, since: at(since_us, 2_000), at: at(since_us, 2_000) });
        let inside = |since_us: u64| Change::Restored(Restored { range, boot: 1, floor_cdb: -10_400, since: at(since_us, 2_000), at: at(since_us, 2_000), lasted_us: None });
        let mut c = site();
        c.on_reception(1, &outside(5 * SECOND));
        // a firing whose band meets the degraded band, and one a hertz above it
        assert_eq!(ask(&c, said(4_000, 870_500_000, 871_000_000)), Other::ReceptionDegraded);
        assert_eq!(ask(&c, said(4_000, 870_500_001, 871_000_000)), Other::NothingMatching);
        assert_eq!(ask(&c, said(4_000, 869_000_000, 869_500_000)), Other::ReceptionDegraded);
        assert_eq!(ask(&c, said(4_000, 869_000_000, 869_499_999)), Other::NothingMatching);
        let mine = said(4_000, 870_000_000, 870_200_000);
        // it stands until it is said to be over, and from then it does not count
        c.on_reception(1, &inside(9 * SECOND));
        assert_eq!(ask(&c, mine), Other::NothingMatching);
        // over only just before the window can have begun (to within both bounds)
        for (restored_us, counts) in [(9_996_000, true), (9_995_999, false)] {
            let mut c = site();
            c.on_reception(1, &outside(5 * SECOND));
            c.on_reception(1, &inside(restored_us));
            assert_eq!(ask(&c, mine) == Other::ReceptionDegraded, counts, "{restored_us}");
        }
        // begun only just after the window can have ended
        for (since_us, counts) in [(10_404_041, true), (10_404_042, false)] {
            let mut c = site();
            c.on_reception(1, &outside(since_us));
            assert_eq!(ask(&c, mine) == Other::ReceptionDegraded, counts, "{since_us}");
        }
        // with no bound on when it began it is taken to have stood from the start, and
        // with none on when it ended, to stand
        let unbounded = Stamp { mono_us: 0, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None };
        let mut c = site();
        c.on_reception(1, &Change::Degraded(Outside { range, boot: 1, side: Side::Above, floor_cdb: -8_000, uncertainty_cdb: 100, since: unbounded, at: unbounded }));
        c.on_reception(1, &Change::Restored(Restored { range, boot: 1, floor_cdb: -10_400, since: unbounded, at: unbounded, lasted_us: None }));
        assert_eq!(ask(&c, mine), Other::ReceptionDegraded);
        // another band's return ends nothing
        let mut c = site();
        c.on_reception(1, &outside(5 * SECOND));
        c.on_reception(1, &Change::Restored(Restored { range: Range { centre_khz: 915_000, ..range }, boot: 1, floor_cdb: -10_400, since: at(6 * SECOND, 0), at: at(6 * SECOND, 0), lasted_us: None }));
        assert_eq!(ask(&c, mine), Other::ReceptionDegraded);
    }

    #[test]
    fn more_bands_outside_than_can_be_held_end_what_the_sensors_silence_is_worth() {
        let range = |n: u32| Range { centre_khz: 900_000 + n * 2_000, width_khz: 1_000, gain: 1, unit: Unit::CentiDbfs, low_cdb: -11_000, high_cdb: -9_500 };
        let outside = |n: u32, since_us: u64| Change::Degraded(Outside { range: range(n), boot: 1, side: Side::Above, floor_cdb: -8_000, uncertainty_cdb: 100, since: at(since_us, 0), at: at(since_us, 0) });
        let inside = |n: u32, since_us: u64| Change::Restored(Restored { range: range(n), boot: 1, floor_cdb: -10_400, since: at(since_us, 0), at: at(since_us, 0), lasted_us: None });
        let mine = said(4_000, 870_000_000, 870_200_000);
        // four bands elsewhere, outside and inside again before the window: all held
        let mut c = site();
        for n in 0..KEPT as u32 {
            c.on_reception(1, &outside(n, SECOND));
            c.on_reception(1, &inside(n, (2 + n as u64) * SECOND));
        }
        assert_eq!(ask(&c, mine), Other::NothingMatching);
        // a fifth takes the place of the one that ended first, at 2 s: up to then
        // something this sensor said is gone, which is before the window
        c.on_reception(1, &outside(9, 20 * SECOND));
        assert_eq!((c.sensors[1].forgotten_until, ask(&c, mine)), (2 * SECOND, Other::NothingMatching));
        // and one that takes the place of what ended at 12 s, after the window began
        let mut c = site();
        for n in 0..KEPT as u32 {
            c.on_reception(1, &outside(n, SECOND));
            c.on_reception(1, &inside(n, 12 * SECOND));
        }
        c.on_reception(1, &outside(9, 20 * SECOND));
        assert_eq!(ask(&c, mine), Other::NotKept);
        // four bands that all still stand, and a fifth: nothing more can be held
        let mut c = site();
        for n in 0..KEPT as u32 + 1 {
            c.on_reception(1, &outside(n, 30 * SECOND));
        }
        assert_eq!((c.sensors[1].forgotten_until, ask(&c, mine)), (u64::MAX, Other::NotKept));
    }

    #[test]
    fn a_sensor_that_does_not_receive_the_band_is_asked_nothing_else() {
        let mut c = Compare::<2, 4>::new(CONFIG, [(868_000_000, 876_000_000), (870_000_000, 871_000_000)]).unwrap();
        // never heard from, which would be the answer if it covered the band
        assert_eq!(ask(&c, said(4_000, 870_000_000, 871_000_000)), Other::NotReceiving);
        assert_eq!(ask(&c, said(4_000, 869_999_999, 871_000_000)), Other::NotCovered);
        assert_eq!(ask(&c, said(4_000, 870_000_000, 871_000_001)), Other::NotCovered);
        // a firing in a window with no common time is compared with nothing
        c.sensors[1].band = (868_000_000, 876_000_000);
        let mine = said(4_000, 870_000_000, 871_000_000);
        let mut untimed = heard(10 * SECOND, &[mine], WHOLE);
        untimed.stretch = None;
        assert_eq!(c.other(&untimed, &mine, &c.sensors[1]), Other::NoCommonTime);
    }
}
