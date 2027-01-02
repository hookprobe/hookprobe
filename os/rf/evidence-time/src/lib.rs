// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # evidence-time
//!
//! Time for evidence records: what a sensor's clock says, as an estimate of common
//! time with a bound on how wrong it can be. Backlog item T-1 at its first validation
//! level, written to ADR 0101 ("evidence time carries its uncertainty and its trust"). This
//! is a model of it to test against, not the time service.
//!
//! - **D1.** A [`Stamp`] holds the sensor's own monotonic time, an estimate of common
//!   time, a bound on the error of that estimate, and where the clock was set from
//!   ([`Source`]).
//! - **D2.** The bound only widens while the clock is not set again: by the stated
//!   drift of the oscillator, for as long as has passed. Only a reading the caller
//!   marks as authenticated narrows it. ([`Clock`])
//! - **D3.** Two events are in order only if their bounds say so; otherwise they may be
//!   the same moment, and the answer carries both bounds. ([`relate`], [`Span`])
//! - **D5, D6.** An answer gives a bound only once it is confirmed, and nothing expires by
//!   a time that is not. ([`trust`])
//! - **D6.** The sensors of one node share the node's own clock, which needs no date
//!   ([`Source::Node`], [`Scale`]); the node puts the date on afterwards ([`Clock::date`]).
//! - Condition OP-04 of the evidence schema, "sensor clock unsynchronised, or time
//!   uncertainty above the configured bound", is [`Clock::condition`].
//!
//! ## What the bound rests on
//!
//! A stamp's bound holds if three things do, and this crate can check none of them:
//!
//! 1. The oscillator drifts no more than [`Config::drift_ppm`]. No figure is built in.
//!    heqk's figure comes from a run on a CM5 that has not been made.
//! 2. A reading marked authenticated was true to within the uncertainty it stated.
//!    [`Clock`] takes the caller's word. [`trust::TrustedClock`] decides it by D5: heqk's
//!    strict SNTP alone does not count.
//! 3. The monotonic time handed in is the oscillator's, read when the event happened.
//!
//! When two authenticated readings cannot both be true, the clock says so
//! ([`Taken::disagreed`]) and keeps a bound wide enough for either: it stays right if
//! one of the two was. It cannot tell which one was wrong, or whether the drift figure
//! is.
//!
//! ## Two different uncertainties
//!
//! `rf_evidence::Provenance::time_uncertainty_us` is how far off a receive time may be
//! **on the sensor's own clock** (one spectrum frame, for example). The bound here is
//! how far that clock may be from **common time**. [`Clock::stamp`] adds the first to
//! the second. Two events on one sensor are compared far better by their monotonic
//! times ([`Config::gap`]) than by their stamps.
//!
//! ## Not here
//!
//! No clock is read and no time protocol is spoken: the caller hands in monotonic
//! times and readings. No evidence record carries a stamp yet, and the
//! record formats are the kernel owner's. Not called by the kernel.
//!
//! `no_std`, no heap, no floating point. Times are microseconds; common time is
//! microseconds since the Unix epoch.

use rf_evidence::Provenance;

pub mod trust;

/// A bound that is no bound: the estimate may be wrong by any amount.
pub const UNBOUNDED: u64 = u64::MAX;
/// The largest drift a configuration may state: one part in ten.
pub const MAX_DRIFT_PPM: u32 = 100_000;

/// Where the clock was last set from. The list is ADR 0101 D1's, and the
/// node of D6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// Never set.
    None,
    /// A battery-backed clock on the board.
    Rtc,
    /// A network time reply.
    Sntp,
    /// Precision time over Ethernet. No heqk platform has it today.
    Ptp,
    /// A satellite receiver. No heqk platform has one today.
    Gnss,
    /// The owner typed it in.
    Owner,
    /// The monotonic clock of the sensor's own node, in that node's present start. It is
    /// no date, and it means nothing to another node. See [`Scale`].
    ///
    /// The sensor's clock is then held against another oscillator, not against true
    /// time. So its [`Config::drift_ppm`] has to be **the sum** of what the two may drift.
    Node,
}

/// What an estimate counts. Two that count different things cannot be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scale {
    /// Microseconds since the Unix epoch.
    Common,
    /// Microseconds of one node's monotonic clock.
    Node,
}

impl Source {
    /// `None` for a clock that was never set.
    pub const fn scale(self) -> Option<Scale> {
        match self {
            Source::None => None,
            Source::Node => Some(Scale::Node),
            Source::Rtc | Source::Sntp | Source::Ptp | Source::Gnss | Source::Owner => Some(Scale::Common),
        }
    }
}

/// Why [`Clock::new`] refused a configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// `drift_ppm` is zero (a clock with no drift stated) or above [`MAX_DRIFT_PPM`].
    Drift,
    /// `limit_us` is zero or [`UNBOUNDED`].
    Limit,
}

/// No value here has a default: each is a statement about the hardware or a choice of
/// the operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// The most the oscillator can gain or lose, in parts per million.
    pub drift_ppm: u32,
    /// A reading that would move an already synchronised clock by more than this is
    /// refused, as heqk's own clock does today (one hour there). [`UNBOUNDED`] for no
    /// such limit.
    pub max_resync_step_us: u64,
    /// The bound above which [`Clock::condition`] reports the clock as too uncertain.
    pub limit_us: u64,
}

impl Config {
    fn check(&self) -> Result<(), ConfigError> {
        if self.drift_ppm == 0 || self.drift_ppm > MAX_DRIFT_PPM {
            return Err(ConfigError::Drift);
        }
        if self.limit_us == 0 || self.limit_us == UNBOUNDED {
            return Err(ConfigError::Limit);
        }
        Ok(())
    }

    /// How far the oscillator can be off after counting `elapsed_us`, rounded up. If it
    /// runs slow by the stated drift, more time has passed than it counted, so this is
    /// a little more than `elapsed_us * drift_ppm / 1e6`.
    pub fn drift_over(&self, elapsed_us: u64) -> u64 {
        let (ppm, million) = (self.drift_ppm as u128, 1_000_000u128);
        let widened = (elapsed_us as u128 * ppm).div_ceil(million - ppm);
        u64::try_from(widened).unwrap_or(UNBOUNDED)
    }

    /// The time between two events on **one** clock, from their monotonic times, and
    /// how far off that can be. This does not depend on the clock ever having been set.
    pub fn gap(&self, a_mono_us: u64, b_mono_us: u64) -> (u64, u64) {
        let gap = a_mono_us.abs_diff(b_mono_us);
        (gap, self.drift_over(gap))
    }
}

/// What a time source said the common time was, at the moment the caller read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub wall_us: u64,
    /// How far off the source itself may be, with the delay of getting its answer.
    pub uncertainty_us: u64,
    pub source: Source,
    /// The caller checked that the reading came from the source it trusts. Only such a
    /// reading gives the clock a bound.
    pub authenticated: bool,
}

/// Why a reading was not taken. The clock is as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The reading names no source.
    NoSource,
    /// The clock is synchronised, and this reading is not authenticated or states no
    /// bound.
    NotAuthenticated,
    /// It would move a synchronised clock by more than the configured step.
    StepTooLarge { step_us: i64 },
    /// It agrees with the clock and is no more certain than the clock already is.
    NotBetter,
}

/// A reading was taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Taken {
    /// How far the estimate moved. `None` if there was none before.
    pub step_us: Option<i64>,
    /// The reading was not authenticated: there is an estimate now, with no bound.
    pub provisional: bool,
    /// The reading and the clock could not both be right: they were further apart than
    /// their two bounds together. The reading was taken, with a bound wide enough to
    /// hold what the clock said as well.
    pub disagreed: bool,
}

/// Whether the clock was ever set, and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Never,
    /// Set from a reading that was not authenticated: an estimate with no bound.
    Provisional,
    Synchronised,
}

/// Condition OP-04 of the evidence schema. An operational condition of the sensor: it
/// says nothing about the radio environment and nothing about a threat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Condition {
    Unsynchronised,
    AboveLimit { uncertainty_us: u64 },
}

impl Condition {
    /// The schema's wording.
    pub const fn name(&self) -> &'static str {
        match self {
            Condition::Unsynchronised => "sensor clock unsynchronised",
            Condition::AboveLimit { .. } => "time uncertainty above the configured bound",
        }
    }
}

/// Counts since the clock was made. They never go down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub taken: u32,
    pub taken_provisional: u32,
    pub refused_no_source: u32,
    pub refused_not_authenticated: u32,
    pub refused_step: u32,
    pub refused_not_better: u32,
    pub disagreements: u32,
}

/// A moment, as one sensor knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stamp {
    /// The sensor's own monotonic time.
    pub mono_us: u64,
    /// The estimate of common time, or of the node's time if `source` is
    /// [`Source::Node`]. `None` if the clock was never set.
    pub wall_us: Option<u64>,
    /// The moment was within this of `wall_us`. [`UNBOUNDED`] if nothing bounds it.
    pub uncertainty_us: u64,
    pub source: Source,
}

/// A stretch of common time, or of the node's, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Interval {
    pub earliest_us: u64,
    pub latest_us: u64,
}

impl Stamp {
    /// When the moment can have been. `None` without an estimate or without a bound.
    pub fn interval(&self) -> Option<Interval> {
        let wall = self.wall_us?;
        (self.uncertainty_us != UNBOUNDED)
            .then(|| Interval { earliest_us: wall.saturating_sub(self.uncertainty_us), latest_us: wall.saturating_add(self.uncertainty_us) })
    }
}

/// How two moments lie, as far as their bounds allow saying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// The first was certainly earlier.
    Before,
    /// The first was certainly later.
    After,
    /// Neither: they may have been the same moment.
    Overlapping(Overlap),
    /// One of them has no bound, or they are on different [`Scale`]s, so nothing can be
    /// said.
    Unknown,
}

/// The stretch in which two moments may both have been, with the bound of each: what a
/// record that joins the two has to carry (ADR 0101 D3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overlap {
    pub from_us: u64,
    pub until_us: u64,
    pub a_uncertainty_us: u64,
    pub b_uncertainty_us: u64,
}

/// Compare two moments, from any two clocks.
pub fn relate(a: &Stamp, b: &Stamp) -> Relation {
    if a.source.scale() != b.source.scale() {
        return Relation::Unknown;
    }
    let (Some(ia), Some(ib)) = (a.interval(), b.interval()) else { return Relation::Unknown };
    if ia.latest_us < ib.earliest_us {
        Relation::Before
    } else if ib.latest_us < ia.earliest_us {
        Relation::After
    } else {
        Relation::Overlapping(Overlap {
            from_us: ia.earliest_us.max(ib.earliest_us),
            until_us: ia.latest_us.min(ib.latest_us),
            a_uncertainty_us: a.uncertainty_us,
            b_uncertainty_us: b.uncertainty_us,
        })
    }
}

/// Something that lasted: from one moment to a later one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: Interval,
    pub end: Interval,
}

/// For how long two things were both there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanOverlap {
    /// They were both there for at least this long, whatever the true times.
    pub certain_us: u64,
    /// And for at most this long.
    pub possible_us: u64,
}

impl Span {
    /// `None` if either end has no bound, or they are on different [`Scale`]s. Only spans
    /// on one scale may be handed to [`Span::overlap`].
    pub fn new(start: &Stamp, end: &Stamp) -> Option<Span> {
        if start.source.scale() != end.source.scale() {
            return None;
        }
        Some(Span { start: start.interval()?, end: end.interval()? })
    }

    /// A rule that needs two things to have overlapped for some time can rely on
    /// `certain_us` only.
    pub fn overlap(&self, other: &Span) -> SpanOverlap {
        let certain = self.end.earliest_us.min(other.end.earliest_us).saturating_sub(self.start.latest_us.max(other.start.latest_us));
        let possible = self.end.latest_us.min(other.end.latest_us).saturating_sub(self.start.earliest_us.max(other.start.earliest_us));
        SpanOverlap { certain_us: certain, possible_us: possible }
    }
}

#[derive(Debug, Clone, Copy)]
struct Anchor {
    mono_us: u64,
    wall_us: u64,
    /// [`UNBOUNDED`] for a provisional estimate.
    uncertainty_us: u64,
    source: Source,
}

/// One sensor's estimate of common time.
#[derive(Debug, Clone)]
pub struct Clock {
    cfg: Config,
    anchor: Option<Anchor>,
    stats: Stats,
}

impl Clock {
    pub fn new(cfg: Config) -> Result<Self, ConfigError> {
        cfg.check()?;
        Ok(Clock { cfg, anchor: None, stats: Stats::default() })
    }

    pub fn config(&self) -> Config {
        self.cfg
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Where it was last set from.
    pub fn source(&self) -> Source {
        self.anchor.map_or(Source::None, |a| a.source)
    }

    /// As if it had never been set. The counts stay.
    pub fn forget(&mut self) {
        self.anchor = None;
    }

    /// For a sensor whose channel to its node was opened anew: the node may have started
    /// again, and its clock with it, so the node's time from before means nothing now. A
    /// date stays.
    pub fn forget_node_time(&mut self) {
        if self.source() == Source::Node {
            self.forget();
        }
    }

    /// For a node: the date of a moment one of its sensors stamped on this node's own
    /// clock, by this clock, in **the same start of the node**. The bounds add up, and the
    /// drift of this clock is taken over both. A stamp that is not on the node's clock
    /// comes back as it is.
    pub fn date(&self, at: &Stamp) -> Stamp {
        let (Source::Node, Some(node_us)) = (at.source, at.wall_us) else { return *at };
        let within = u32::try_from(at.uncertainty_us);
        let mut dated = self.stamp(node_us, within.unwrap_or(0));
        if within.is_err() {
            dated.uncertainty_us = UNBOUNDED;
        }
        dated.mono_us = at.mono_us;
        dated
    }

    pub fn state(&self) -> State {
        match self.anchor {
            None => State::Never,
            Some(a) if a.uncertainty_us == UNBOUNDED => State::Provisional,
            Some(_) => State::Synchronised,
        }
    }

    /// The stamp of an event the sensor timed at `mono_us`, to within `measured_within_us`
    /// on its own clock. An event from before the clock was set is dated back from
    /// when it was.
    ///
    /// The oscillator may have drifted over the timing error as well: an event timed
    /// early by all of `measured_within_us` happened that much further from where the
    /// clock was set. So the drift is taken over both.
    pub fn stamp(&self, mono_us: u64, measured_within_us: u32) -> Stamp {
        let Some(a) = self.anchor else {
            return Stamp { mono_us, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None };
        };
        let elapsed = mono_us.abs_diff(a.mono_us);
        let wall = if mono_us >= a.mono_us { a.wall_us.saturating_add(elapsed) } else { a.wall_us.saturating_sub(elapsed) };
        let uncertainty = if a.uncertainty_us == UNBOUNDED {
            UNBOUNDED
        } else {
            let furthest = elapsed.saturating_add(measured_within_us as u64);
            a.uncertainty_us.saturating_add(self.cfg.drift_over(furthest)).saturating_add(measured_within_us as u64)
        };
        Stamp { mono_us, wall_us: Some(wall), uncertainty_us: uncertainty, source: a.source }
    }

    /// The stamp of a record's receive time, with the uncertainty the record states.
    pub fn stamp_of(&self, provenance: &Provenance) -> Stamp {
        self.stamp(provenance.rx_time_us, provenance.time_uncertainty_us)
    }

    /// OP-04, at `mono_us`: `None` while the clock is synchronised and within the
    /// configured limit.
    pub fn condition(&self, mono_us: u64) -> Option<Condition> {
        if self.state() != State::Synchronised {
            return Some(Condition::Unsynchronised);
        }
        let uncertainty_us = self.stamp(mono_us, 0).uncertainty_us;
        (uncertainty_us > self.cfg.limit_us).then_some(Condition::AboveLimit { uncertainty_us })
    }

    /// A time source answered: at `mono_us` on this sensor's clock it said `reading`.
    ///
    /// - A reading that is not authenticated, or states no bound, gives an estimate
    ///   with no bound, and only while the clock is not synchronised.
    /// - The first authenticated reading is taken whatever it says.
    /// - After that, a reading is taken if it is more certain than the clock has
    ///   become. One that cannot be true together with the clock is taken too, flagged,
    ///   with a bound that holds both.
    /// - A reading on the other [`Scale`] has nothing to be compared with: a sound one
    ///   starts the clock again on its scale.
    pub fn offer(&mut self, mono_us: u64, reading: Reading) -> Result<Taken, Refusal> {
        if reading.source == Source::None {
            self.stats.refused_no_source = self.stats.refused_no_source.saturating_add(1);
            return Err(Refusal::NoSource);
        }
        let now = self.stamp(mono_us, 0);
        let other_scale = now.source.scale() != reading.source.scale();
        let step_us = now.wall_us.filter(|_| !other_scale).map(|wall| {
            let step = reading.wall_us as i128 - wall as i128;
            step.clamp(i64::MIN as i128, i64::MAX as i128) as i64
        });
        let synchronised = self.state() == State::Synchronised;
        let sound = reading.authenticated && reading.uncertainty_us != UNBOUNDED;
        let anchor = |uncertainty_us| Some(Anchor { mono_us, wall_us: reading.wall_us, uncertainty_us, source: reading.source });

        if !sound {
            if synchronised {
                self.stats.refused_not_authenticated = self.stats.refused_not_authenticated.saturating_add(1);
                return Err(Refusal::NotAuthenticated);
            }
            self.anchor = anchor(UNBOUNDED);
            self.stats.taken_provisional = self.stats.taken_provisional.saturating_add(1);
            return Ok(Taken { step_us, provisional: true, disagreed: false });
        }
        if !synchronised || other_scale {
            self.anchor = anchor(reading.uncertainty_us);
            self.stats.taken = self.stats.taken.saturating_add(1);
            return Ok(Taken { step_us, provisional: false, disagreed: false });
        }

        let step = step_us.unwrap_or(0);
        let moved = step.unsigned_abs();
        if moved > self.cfg.max_resync_step_us {
            self.stats.refused_step = self.stats.refused_step.saturating_add(1);
            return Err(Refusal::StepTooLarge { step_us: step });
        }
        let disagreed = moved > now.uncertainty_us.saturating_add(reading.uncertainty_us);
        if disagreed {
            // one of the two is wrong and nothing here says which: hold both
            self.stats.disagreements = self.stats.disagreements.saturating_add(1);
            self.anchor = anchor(reading.uncertainty_us.max(moved.saturating_add(now.uncertainty_us)));
        } else if reading.uncertainty_us >= now.uncertainty_us {
            self.stats.refused_not_better = self.stats.refused_not_better.saturating_add(1);
            return Err(Refusal::NotBetter);
        } else {
            self.anchor = anchor(reading.uncertainty_us);
        }
        self.stats.taken = self.stats.taken.saturating_add(1);
        Ok(Taken { step_us, provisional: false, disagreed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made-up figures: no drift was measured on any board.
    const CFG: Config = Config { drift_ppm: 100, max_resync_step_us: 3_600_000_000, limit_us: 250_000 };
    /// A moment late in 2026, microseconds since the Unix epoch.
    const NOON: u64 = 1_798_200_000_000_000;
    const SECOND: u64 = 1_000_000;

    fn sntp(wall_us: u64, uncertainty_us: u64) -> Reading {
        Reading { wall_us, uncertainty_us, source: Source::Sntp, authenticated: true }
    }

    fn rtc(wall_us: u64) -> Reading {
        Reading { wall_us, uncertainty_us: 2 * SECOND, source: Source::Rtc, authenticated: false }
    }

    /// A clock synchronised at monotonic time 10 s to `NOON`, within 20 ms.
    fn synchronised() -> Clock {
        let mut c = Clock::new(CFG).unwrap();
        assert_eq!(c.offer(10 * SECOND, sntp(NOON, 20_000)), Ok(Taken { step_us: None, provisional: false, disagreed: false }));
        c
    }

    #[test]
    fn a_configuration_must_state_a_drift_and_a_limit() {
        assert_eq!(Clock::new(Config { drift_ppm: 0, ..CFG }).err(), Some(ConfigError::Drift));
        assert_eq!(Clock::new(Config { drift_ppm: MAX_DRIFT_PPM + 1, ..CFG }).err(), Some(ConfigError::Drift));
        assert_eq!(Clock::new(Config { limit_us: 0, ..CFG }).err(), Some(ConfigError::Limit));
        assert_eq!(Clock::new(Config { limit_us: UNBOUNDED, ..CFG }).err(), Some(ConfigError::Limit));
        assert!(Clock::new(Config { drift_ppm: MAX_DRIFT_PPM, max_resync_step_us: UNBOUNDED, limit_us: 1 }).is_ok());
        assert_eq!(Clock::new(CFG).unwrap().config(), CFG);
    }

    #[test]
    fn drift_is_rounded_up_and_covers_a_slow_clock() {
        assert_eq!(CFG.drift_over(0), 0);
        assert_eq!(CFG.drift_over(1), 1, "any time at all is at least a microsecond of doubt");
        // 100 ppm of a second is 100 µs; a clock 100 ppm slow has counted a second when
        // 1.0001 s have passed, which is 100.01 µs more
        assert_eq!(CFG.drift_over(SECOND), 101);
        assert_eq!(CFG.drift_over(3_600 * SECOND), 360_037);
        assert_eq!(CFG.drift_over(86_400 * SECOND), 8_640_865);
        assert_eq!(Config { drift_ppm: MAX_DRIFT_PPM, ..CFG }.drift_over(9 * SECOND), SECOND);
        assert_eq!(CFG.drift_over(u64::MAX), 1_844_858_893_260_282);
        assert_eq!(Config { drift_ppm: MAX_DRIFT_PPM, ..CFG }.drift_over(u64::MAX), 2_049_638_230_412_172_402);
    }

    #[test]
    fn a_clock_never_set_gives_no_common_time() {
        let c = Clock::new(CFG).unwrap();
        assert_eq!(c.state(), State::Never);
        let s = c.stamp(5 * SECOND, 40);
        assert_eq!(s, Stamp { mono_us: 5 * SECOND, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None });
        assert_eq!(s.interval(), None);
        assert_eq!(c.condition(5 * SECOND), Some(Condition::Unsynchronised));
        assert_eq!(c.stats(), Stats::default());
    }

    #[test]
    fn the_board_clock_gives_an_estimate_and_no_bound() {
        let mut c = Clock::new(CFG).unwrap();
        assert_eq!(c.offer(2 * SECOND, rtc(NOON)), Ok(Taken { step_us: None, provisional: true, disagreed: false }));
        assert_eq!(c.state(), State::Provisional);
        let s = c.stamp(3 * SECOND, 0);
        assert_eq!((s.wall_us, s.uncertainty_us, s.source), (Some(NOON + SECOND), UNBOUNDED, Source::Rtc));
        assert_eq!(s.interval(), None, "an estimate nobody vouched for bounds nothing");
        assert_eq!(c.condition(3 * SECOND), Some(Condition::Unsynchronised));
        // another one replaces it
        assert_eq!(c.offer(4 * SECOND, rtc(NOON + 10 * SECOND)).unwrap().step_us, Some(8 * SECOND as i64));
        // an authenticated reading that states no bound is no better
        let unbounded = Reading { uncertainty_us: UNBOUNDED, ..sntp(NOON, 0) };
        assert!(c.offer(5 * SECOND, unbounded).unwrap().provisional);
        assert_eq!(c.state(), State::Provisional);
        // the first authenticated reading may move it by any amount: here, three days back
        let taken = c.offer(6 * SECOND, sntp(NOON - 259_200 * SECOND, 15_000)).unwrap();
        assert_eq!(taken, Taken { step_us: Some(-(259_201 * SECOND as i64)), provisional: false, disagreed: false });
        assert_eq!(c.state(), State::Synchronised);
        assert_eq!(c.stats(), Stats { taken: 1, taken_provisional: 3, ..Stats::default() });
    }

    #[test]
    fn a_reading_with_no_source_is_refused() {
        let mut c = Clock::new(CFG).unwrap();
        let nameless = Reading { source: Source::None, ..sntp(NOON, 1_000) };
        assert_eq!(c.offer(SECOND, nameless), Err(Refusal::NoSource));
        assert_eq!((c.state(), c.stats().refused_no_source), (State::Never, 1));
    }

    #[test]
    fn an_event_timed_early_is_still_inside_its_stamp() {
        // An oscillator that loses a tenth, the most a configuration may state: while it
        // counts 900 ms, a second passes. Set exactly at a count of nothing.
        let mut c = Clock::new(Config { drift_ppm: MAX_DRIFT_PPM, ..CFG }).unwrap();
        c.offer(0, sntp(NOON, 0)).unwrap();
        // An event at a count of 900 ms happened at NOON + 1 s. Timed exactly:
        let exact = c.stamp(900_000, 0);
        assert_eq!((exact.wall_us, exact.uncertainty_us), (Some(NOON + 900_000), 100_000));
        assert_eq!(exact.interval().unwrap().latest_us, NOON + SECOND);
        // Timed 9 ms early, as the caller says it may be: the drift is over the 900 ms the
        // event may have been at, not the 891 ms it was timed at. Taken over 891 ms the
        // interval would end 1 ms before the event.
        let early = c.stamp(891_000, 9_000);
        assert_eq!((early.wall_us, early.uncertainty_us), (Some(NOON + 891_000), 100_000 + 9_000));
        assert_eq!(early.interval().unwrap().latest_us, NOON + SECOND);
        // Timed 9 ms late, the event may have been 9 ms nearer: nothing is lost by that.
        let late = c.stamp(909_000, 9_000);
        assert!(late.interval().unwrap().earliest_us <= NOON + SECOND && NOON + SECOND <= late.interval().unwrap().latest_us);
    }

    #[test]
    fn the_bound_is_the_readings_and_widens_with_time() {
        let c = synchronised();
        assert_eq!(c.state(), State::Synchronised);
        let at = |mono: u64| c.stamp(mono, 0);
        assert_eq!(at(10 * SECOND), Stamp { mono_us: 10 * SECOND, wall_us: Some(NOON), uncertainty_us: 20_000, source: Source::Sntp });
        assert_eq!((at(11 * SECOND).wall_us, at(11 * SECOND).uncertainty_us), (Some(NOON + SECOND), 20_101));
        assert_eq!(at(3_610 * SECOND).uncertainty_us, 20_000 + 360_037, "an hour later");
        assert_eq!(at(10 * SECOND).interval(), Some(Interval { earliest_us: NOON - 20_000, latest_us: NOON + 20_000 }));
        // it never narrows by itself
        let mut last = 0;
        for minutes in 0..10_000u64 {
            let u = at(10 * SECOND + minutes * 60 * SECOND).uncertainty_us;
            assert!(u >= last && (minutes == 0 || u > last));
            last = u;
        }
        // at the end of the clock's range it is still a sum, not a wrapped number
        let end = c.stamp(u64::MAX, u32::MAX);
        // (the drift is over the whole range: the count and the timing error together go past its end)
        assert_eq!(end.uncertainty_us, 20_000 + 1_844_858_893_260_282 + u32::MAX as u64);
        assert_eq!(end.wall_us, Some(u64::MAX), "common time stops at the end of its range");
        // and a bound too large to hold is no bound
        let mut vague = Clock::new(CFG).unwrap();
        vague.offer(0, sntp(NOON, u64::MAX - 50)).unwrap();
        assert_eq!((vague.state(), vague.stamp(0, 0).uncertainty_us), (State::Synchronised, u64::MAX - 50));
        assert_eq!(vague.stamp(SECOND, 0).uncertainty_us, UNBOUNDED);
        assert_eq!(vague.stamp(SECOND, 0).interval(), None);
    }

    #[test]
    fn an_event_before_the_clock_was_set_is_dated_back() {
        let c = synchronised();
        let s = c.stamp(4 * SECOND, 0);
        assert_eq!((s.wall_us, s.uncertainty_us), (Some(NOON - 6 * SECOND), 20_000 + 601));
        // before the start of common time there is nothing to subtract from
        let mut early = Clock::new(CFG).unwrap();
        early.offer(10 * SECOND, sntp(3 * SECOND, 1_000)).unwrap();
        assert_eq!(early.stamp(0, 0).wall_us, Some(0));
        assert_eq!(early.stamp(0, 0).interval().unwrap().earliest_us, 0);
    }

    #[test]
    fn the_sensors_own_timing_error_is_added() {
        let c = synchronised();
        assert_eq!(c.stamp(11 * SECOND, 84).uncertainty_us, 20_101 + 84);
        let provenance = Provenance { sensor_id: 7, rx_time_us: 11 * SECOND, time_uncertainty_us: 84 };
        assert_eq!(c.stamp_of(&provenance), c.stamp(11 * SECOND, 84));
    }

    #[test]
    fn a_synchronised_clock_takes_nothing_unauthenticated() {
        let mut c = synchronised();
        let before = c.stamp(60 * SECOND, 0);
        assert_eq!(c.offer(50 * SECOND, rtc(NOON + 500 * SECOND)), Err(Refusal::NotAuthenticated));
        let unbounded = Reading { uncertainty_us: UNBOUNDED, ..sntp(NOON + 40 * SECOND, 0) };
        assert_eq!(c.offer(50 * SECOND, unbounded), Err(Refusal::NotAuthenticated));
        assert_eq!(c.stamp(60 * SECOND, 0), before);
        assert_eq!((c.state(), c.stats().refused_not_authenticated), (State::Synchronised, 2));
    }

    #[test]
    fn a_reading_is_taken_when_it_is_more_certain_than_the_clock_has_become() {
        let mut c = synchronised();
        // ten minutes on, the bound is 20 ms + 60.006 ms
        let later = 610 * SECOND;
        assert_eq!(c.stamp(later, 0).uncertainty_us, 80_007);
        // a reading that agrees and is no more certain changes nothing
        let before = c.stamp(later, 0);
        assert_eq!(c.offer(later, sntp(NOON + 600 * SECOND + 30_000, 80_007)), Err(Refusal::NotBetter));
        assert_eq!(c.offer(later, sntp(NOON + 600 * SECOND - 30_000, 200_000)), Err(Refusal::NotBetter));
        assert_eq!(c.stamp(later, 0), before);
        // one that is more certain is taken, and the step is what it moved
        let taken = c.offer(later, sntp(NOON + 600 * SECOND + 30_000, 25_000)).unwrap();
        assert_eq!(taken, Taken { step_us: Some(30_000), provisional: false, disagreed: false });
        assert_eq!(c.stamp(later, 0), Stamp { mono_us: later, wall_us: Some(NOON + 600 * SECOND + 30_000), uncertainty_us: 25_000, source: Source::Sntp });
        assert_eq!(c.stats(), Stats { taken: 2, refused_not_better: 2, ..Stats::default() });
    }

    #[test]
    fn two_readings_that_cannot_both_be_true_are_flagged_and_both_held() {
        let mut c = synchronised();
        // a second later the clock is sure to 20.101 ms; a reading sure to 5 ms says it is 3 s later
        let taken = c.offer(11 * SECOND, sntp(NOON + 4 * SECOND, 5_000)).unwrap();
        assert_eq!(taken, Taken { step_us: Some(3 * SECOND as i64), provisional: false, disagreed: true });
        let s = c.stamp(11 * SECOND, 0);
        assert_eq!((s.wall_us, s.uncertainty_us), (Some(NOON + 4 * SECOND), 3 * SECOND + 20_101));
        let i = s.interval().unwrap();
        assert!(i.earliest_us <= NOON + SECOND - 20_101 && i.latest_us >= NOON + 4 * SECOND + 5_000, "what either said is inside");
        assert_eq!(c.stats().disagreements, 1);
        // right at the edge of the two bounds is not a disagreement
        let mut c = synchronised();
        let taken = c.offer(11 * SECOND, sntp(NOON + SECOND + 25_101, 5_000)).unwrap();
        assert!(!taken.disagreed);
        let mut c = synchronised();
        assert!(c.offer(11 * SECOND, sntp(NOON + SECOND + 25_102, 5_000)).unwrap().disagreed);
        // a reading earlier than the clock, the same way
        let mut c = synchronised();
        let taken = c.offer(11 * SECOND, sntp(NOON - 9 * SECOND, 5_000)).unwrap();
        assert_eq!((taken.step_us, taken.disagreed), (Some(-(10 * SECOND as i64)), true));
        assert_eq!(c.stamp(11 * SECOND, 0).uncertainty_us, 10 * SECOND + 20_101);
    }

    #[test]
    fn a_step_over_the_limit_is_refused_once_synchronised() {
        let mut c = synchronised();
        let before = c.stamp(20 * SECOND, 0);
        let hour = 3_600 * SECOND;
        assert_eq!(c.offer(11 * SECOND, sntp(NOON + SECOND + hour + 1, 1_000)), Err(Refusal::StepTooLarge { step_us: hour as i64 + 1 }));
        assert_eq!(c.offer(11 * SECOND, sntp(NOON + SECOND - hour - 1, 1_000)), Err(Refusal::StepTooLarge { step_us: -(hour as i64) - 1 }));
        assert_eq!(c.stamp(20 * SECOND, 0), before);
        assert_eq!(c.stats().refused_step, 2);
        // exactly the limit is taken (and flagged: it cannot be true together with the clock)
        assert!(c.offer(11 * SECOND, sntp(NOON + SECOND + hour, 1_000)).unwrap().disagreed);
        // with no limit configured, any step is
        let mut c = Clock::new(Config { max_resync_step_us: UNBOUNDED, ..CFG }).unwrap();
        c.offer(10 * SECOND, sntp(NOON, 20_000)).unwrap();
        assert!(c.offer(11 * SECOND, sntp(NOON + 400 * hour, 1_000)).unwrap().disagreed);
    }

    #[test]
    fn the_condition_follows_the_bound() {
        let mut c = synchronised();
        assert_eq!(c.condition(10 * SECOND), None);
        // 250 ms is reached when drift has added 230 ms: after 2299.77 s on this clock
        assert_eq!(c.condition(10 * SECOND + 2_299_000_000), None);
        let late = 10 * SECOND + 2_300_000_000;
        assert_eq!(c.condition(late), Some(Condition::AboveLimit { uncertainty_us: 250_024 }));
        assert_eq!(c.condition(late).unwrap().name(), "time uncertainty above the configured bound");
        assert_eq!(Condition::Unsynchronised.name(), "sensor clock unsynchronised");
        c.offer(late, sntp(NOON + 2_300 * SECOND, 20_000)).unwrap();
        assert_eq!(c.condition(late), None);
        // a bound of exactly the limit is within it
        for (limit_us, within) in [(250_024, true), (250_023, false)] {
            let mut c = Clock::new(Config { limit_us, ..CFG }).unwrap();
            c.offer(10 * SECOND, sntp(NOON, 20_000)).unwrap();
            assert_eq!(c.condition(late).is_none(), within, "{limit_us}");
        }
    }

    #[test]
    fn two_moments_are_in_order_only_when_their_bounds_say_so() {
        let stamp = |wall_us: u64, uncertainty_us: u64| Stamp { mono_us: 0, wall_us: Some(wall_us), uncertainty_us, source: Source::Sntp };
        let (a, b) = (stamp(NOON, 30_000), stamp(NOON + 100_000, 50_000));
        assert_eq!(relate(&a, &b), Relation::Before);
        assert_eq!(relate(&b, &a), Relation::After);
        // b's bound a little wider, and they touch: [NOON-30ms, NOON+30ms] and [NOON+30ms, NOON+170ms]
        let b = stamp(NOON + 100_000, 70_000);
        let overlap = Overlap { from_us: NOON + 30_000, until_us: NOON + 30_000, a_uncertainty_us: 30_000, b_uncertainty_us: 70_000 };
        assert_eq!(relate(&a, &b), Relation::Overlapping(overlap));
        assert_eq!(relate(&b, &a), Relation::Overlapping(Overlap { a_uncertainty_us: 70_000, b_uncertainty_us: 30_000, ..overlap }));
        assert_eq!(relate(&a, &stamp(NOON + 100_000, 69_999)), Relation::Before);
        // one inside the other
        let wide = stamp(NOON + 5_000, 2 * SECOND);
        assert_eq!(
            relate(&a, &wide),
            Relation::Overlapping(Overlap { from_us: NOON - 30_000, until_us: NOON + 30_000, a_uncertainty_us: 30_000, b_uncertainty_us: 2 * SECOND })
        );
        assert!(matches!(relate(&a, &a), Relation::Overlapping(_)));
        // no bound, no answer
        let unbounded = stamp(NOON + 3_600 * SECOND, UNBOUNDED);
        let never = Stamp { mono_us: 0, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None };
        for other in [unbounded, never] {
            assert_eq!(relate(&a, &other), Relation::Unknown);
            assert_eq!(relate(&other, &a), Relation::Unknown);
        }
    }

    #[test]
    fn how_long_two_things_overlapped_has_a_floor_and_a_ceiling() {
        let stamp = |wall_us: u64, uncertainty_us: u64| Stamp { mono_us: 0, wall_us: Some(wall_us), uncertainty_us, source: Source::Sntp };
        // a link from 0 to 10 s known to 100 ms, a broadcast from 4 to 20 s known to 500 ms
        let link = Span::new(&stamp(NOON, 100_000), &stamp(NOON + 10 * SECOND, 100_000)).unwrap();
        let broadcast = Span::new(&stamp(NOON + 4 * SECOND, 500_000), &stamp(NOON + 20 * SECOND, 500_000)).unwrap();
        // truly 6 s; at least 9.9 - 4.5 and at most 10.1 - 3.5
        assert_eq!(link.overlap(&broadcast), SpanOverlap { certain_us: 5_400_000, possible_us: 6_600_000 });
        assert_eq!(broadcast.overlap(&link), link.overlap(&broadcast));
        // one after the other, with bounds that touch: perhaps a moment, certainly not for sure
        let after = Span::new(&stamp(NOON + 10 * SECOND + 150_000, 100_000), &stamp(NOON + 12 * SECOND, 100_000)).unwrap();
        assert_eq!(link.overlap(&after), SpanOverlap { certain_us: 0, possible_us: 50_000 });
        let later = Span::new(&stamp(NOON + 11 * SECOND, 100_000), &stamp(NOON + 12 * SECOND, 100_000)).unwrap();
        assert_eq!(link.overlap(&later), SpanOverlap { certain_us: 0, possible_us: 0 });
        // an end with no bound gives no span
        assert_eq!(Span::new(&stamp(NOON, 100_000), &stamp(NOON + SECOND, UNBOUNDED)), None);
    }

    #[test]
    fn on_one_clock_a_gap_is_known_far_better_than_two_stamps() {
        let c = synchronised();
        // two events 2 ms apart, an hour after the clock was set
        let (a, b) = (3_610 * SECOND, 3_610 * SECOND + 2_000);
        assert_eq!(CFG.gap(a, b), (2_000, 1));
        assert_eq!(CFG.gap(b, a), (2_000, 1));
        // their stamps cannot even put them in order
        assert!(matches!(relate(&c.stamp(a, 0), &c.stamp(b, 0)), Relation::Overlapping(_)));
        // and it needs no synchronisation at all
        assert_eq!(Clock::new(CFG).unwrap().config().gap(0, 60 * SECOND), (60 * SECOND, 6_001));
    }
}
