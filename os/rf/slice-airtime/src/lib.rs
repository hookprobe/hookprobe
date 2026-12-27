// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # slice-airtime
//!
//! The time something was on air in a slice of a band within one hour, beside what the
//! band plan allows one device there.
//!
//! Some slices of the 863 to 870 MHz band are kept for alarms, and the plan allows a
//! device there a small share of the time: 0.1, 1 or 10 per cent. The plan defines that
//! share as the sum of one transmitter's time on air over an observation period, which
//! is a continuous hour unless an annex says otherwise ([`PERIOD_US`]). A detector
//! measures, window after window, the share of the window a span was on air
//! ([`steady_detector::Span`]), and a [`meter::Meter`] beside it counts the share of
//! the window anything was on air in a slice, followed or not. A [`Tally`] adds those
//! up for each slice over the last hour and sets the sum beside the limit.
//!
//! # The sum is never too high
//!
//! Every choice goes toward the smaller figure:
//!
//! - A window that was never reported counts as silence.
//! - Two readings of one slice in one window count once, by the larger: two spans may
//!   have been on air at the same moments, and a span and its slice are the same time.
//! - A window is counted only if it began after the one before it ended.
//! - A share is cut to a whole microsecond, and the detector cut it to a whole per cent.
//! - The hour is kept in [`PARTS`] parts of one minute. A window is counted in the part
//!   it began in and may not be longer than a part, so from the start of the oldest
//!   part to the end of the latest window is never more than the hour.
//!
//! So when the sum is above a limit, at least that much was on air inside one
//! continuous hour, **as far as the detector's own measurement holds**. What the
//! detector calls "on air" is a level over its threshold in the span, whatever put it
//! there: a strong transmitter beside the slice, or the receiver's own spur.
//!
//! # What this is not
//!
//! - **Not a breach.** The limit is for one device. A receiver cannot tell two devices
//!   on one channel apart, and ten alarm sensors that each keep the limit are together
//!   ten times over it. [`Change::Above`] says how long something was on air and what
//!   one device may use, and no more.
//! - **Not a cause.** Nothing here names a source or an intent, and there is no word
//!   for either.
//! - **Not the alert.** A change is reported. A record, a detection built on it and any
//!   alert belong to the kernel's rule path.
//! - **Not a threshold.** How many times one device's limit is worth reporting
//!   ([`Config::factor`]) has no default: no recording of these slices has been read.
//! - **Not a quiet slice either.** [`Change::NoLonger`] means the sum can no longer be
//!   said to be above; windows that never came count as silence.

use band_plan::Band;
use steady_detector::Span;

pub mod meter;

/// The observation period the plan measures a duty cycle over, microseconds: one
/// continuous hour (ERC Recommendation 70-03, Appendix 5, read in the edition of
/// February 2025).
pub const PERIOD_US: u64 = 3_600_000_000;

/// The length of one part of the hour, microseconds. No window longer than this is
/// counted.
pub const PART_US: u64 = 60_000_000;

/// The parts kept: the one the latest window began in and the 58 before it. With a
/// window of at most one part after the last, that is the hour and never more.
pub const PARTS: usize = 59;

/// A slice of a band and the most one device may be on air in it, per mille of the hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slice {
    pub low_hz: u64,
    pub high_hz: u64,
    pub limit_pm: u16,
}

impl Slice {
    /// The slice a band of the plan is, if the plan states a duty-cycle limit for it.
    pub fn of(band: &Band) -> Option<Slice> {
        band.duty_limit_pm.map(|limit_pm| Slice { low_hz: band.low_hz, high_hz: band.high_hz, limit_pm })
    }

    /// What one device may be on air in an hour, microseconds.
    pub const fn limit_us(&self) -> u64 {
        PERIOD_US / 1_000 * self.limit_pm as u64
    }

    /// Whether the whole span lies in the slice. A span that reaches over an edge does
    /// not: part of it is in another slice, under another limit or none.
    pub const fn holds(&self, centre_hz: u64, width_hz: u32) -> bool {
        // the edges of a span as `band-plan` takes them
        let low = centre_hz.saturating_sub(width_hz as u64 / 2);
        let high = low.saturating_add(width_hz as u64);
        self.low_hz <= low && high <= self.high_hz
    }
}

/// Every slice the plan states a limit for, in the plan's order.
pub fn slices() -> impl Iterator<Item = Slice> {
    band_plan::BANDS.iter().filter_map(Slice::of)
}

/// One span over one window, as a detector measured it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// The boot of the unit whose clock the times are on.
    pub boot: u32,
    /// The window's start on that clock, microseconds.
    pub start_us: u64,
    /// The window's length, microseconds.
    pub window_us: u32,
    pub centre_hz: u64,
    pub width_hz: u32,
    /// The share of the window the span was on air, per mille. `None` when the detector
    /// did not measure it: such a reading tells the time and nothing else.
    pub on_air_pm: Option<u16>,
}

impl Reading {
    /// The reading a span is, measured over a window of `window_us` in boot `boot`.
    /// `None` for a span that touches the edge of what the detector watched: where it
    /// ends is not known, so neither is the slice it lies in.
    pub fn of_span(boot: u32, span: &Span, window_us: u32) -> Option<Reading> {
        if span.clipped {
            return None;
        }
        let on_air_pm = span.duty_pct.map(|pct| pct.min(100) as u16 * 10);
        Some(Reading { boot, start_us: span.window_start_us, window_us, centre_hz: span.centre_hz, width_hz: span.width_hz, on_air_pm })
    }

    /// The reading a band aggregate from a sensor unit is: a band in whole kilohertz and
    /// the share of the window it was occupied. A unit that runs a [`meter::Meter`]
    /// sends a slice's share that way; the five slices of the plan are whole kilohertz.
    pub const fn of_aggregate(boot: u32, start_us: u64, window_us: u32, centre_khz: u32, width_khz: u32, occupancy_pm: u16) -> Reading {
        Reading { boot, start_us, window_us, centre_hz: centre_khz as u64 * 1_000, width_hz: width_khz.saturating_mul(1_000), on_air_pm: Some(occupancy_pm) }
    }
}

/// The one figure of the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// On air for more than this many times one device's limit is reported. At least 1.
    pub factor: u16,
}

/// Within one hour, something was on air in a slice for longer than [`Config::factor`]
/// times what one device may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Above {
    pub slice: Slice,
    pub boot: u32,
    /// On air at least this long, microseconds.
    pub on_air_us: u64,
    /// What one device may use in an hour, microseconds.
    pub limit_us: u64,
    /// The stretch the time lies in, on the unit's clock: never longer than the hour.
    pub from_us: u64,
    pub until_us: u64,
}

/// What was said of a slice can no longer be said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoLonger {
    pub slice: Slice,
    /// The boot of the reading or the time that showed it.
    pub boot: u32,
    /// The sum now: no more than one device's limit, or 0 after a restart.
    pub on_air_us: u64,
    /// The time that showed it, on the unit's clock.
    pub at_us: u64,
    /// The unit started again, and the count with it: its clock did too.
    pub restarted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Above(Above),
    NoLonger(NoLonger),
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub readings: u64,
    /// Readings of a span that lies wholly in no slice.
    pub outside: u64,
    /// Readings with a window of no length or longer than a part, or a share above the
    /// whole.
    pub refused: u64,
    /// Readings of an older boot, or of a window that began before the last one ended.
    pub out_of_order: u64,
    /// Readings of a window older than the parts kept.
    pub too_old: u64,
    /// Readings without a measured share.
    pub not_measured: u64,
    pub restarts: u64,
    pub above: u64,
    pub no_longer: u64,
}

/// The last window counted.
#[derive(Debug, Clone, Copy)]
struct Last {
    start_us: u64,
    end_us: u64,
    on_air_us: u32,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    slice: Slice,
    boot: Option<u32>,
    /// Time on air by part, microseconds; the part numbered `n` is at `n % PARTS`.
    parts: [u32; PARTS],
    /// The number of the newest part. Every part older than `PARTS` before it is zero.
    newest: u64,
    last: Option<Last>,
    /// Where the hour began when the sum went above.
    above_since: Option<u64>,
}

impl Slot {
    fn begin_again(&mut self) {
        self.parts = [0; PARTS];
        self.newest = 0;
        self.last = None;
        self.above_since = None;
    }

    /// Move to part `part`, emptying every part passed on the way.
    fn advance(&mut self, part: u64) {
        if part <= self.newest {
            return;
        }
        let passed = (part - self.newest).min(PARTS as u64);
        for back in 0..passed {
            self.parts[((part - back) % PARTS as u64) as usize] = 0;
        }
        self.newest = part;
    }

    fn on_air_us(&self) -> u64 {
        self.parts.iter().map(|p| *p as u64).sum()
    }

    /// The start of the oldest part kept.
    fn kept_from_us(&self) -> u64 {
        self.newest.saturating_sub(PARTS as u64 - 1) * PART_US
    }
}

/// What a [`Tally`] knows of one slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub slice: Slice,
    /// The boot the count is in. `None` before the first reading.
    pub boot: Option<u32>,
    /// On air at least this long from `from_us` on, microseconds.
    pub on_air_us: u64,
    pub limit_us: u64,
    pub from_us: u64,
    /// The end of the last window counted.
    pub last_end_us: Option<u64>,
    /// Where the hour began in which the sum went above, while that stands.
    pub above_since_us: Option<u64>,
}

/// The slices of one receiver, at most `S`.
#[derive(Debug, Clone)]
pub struct Tally<const S: usize> {
    cfg: Config,
    slots: [Option<Slot>; S],
    stats: Stats,
}

impl<const S: usize> Tally<S> {
    /// `None` for no slice or more than `S`, a factor of 0, a slice with no width or no
    /// limit, two slices that overlap, or a slice whose limit times the factor is as
    /// long as the parts kept: it could never be reported.
    pub fn new(cfg: Config, slices: &[Slice]) -> Option<Self> {
        if slices.is_empty() || slices.len() > S || cfg.factor == 0 {
            return None;
        }
        let mut slots = [None; S];
        for (i, s) in slices.iter().enumerate() {
            let overlaps = |o: &Slice| o.low_hz < s.high_hz && s.low_hz < o.high_hz;
            let sound = s.low_hz < s.high_hz && s.limit_pm != 0;
            if !sound || s.limit_us() * cfg.factor as u64 >= PARTS as u64 * PART_US || slices[..i].iter().any(overlaps) {
                return None;
            }
            slots[i] = Some(Slot { slice: *s, boot: None, parts: [0; PARTS], newest: 0, last: None, above_since: None });
        }
        Some(Tally { cfg, slots, stats: Stats::default() })
    }

    pub fn config(&self) -> Config {
        self.cfg
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// What is known of each slice, in the order they were given.
    pub fn status(&self) -> impl Iterator<Item = Status> + '_ {
        self.slots.iter().flatten().map(|s| Status {
            slice: s.slice,
            boot: s.boot,
            on_air_us: s.on_air_us(),
            limit_us: s.slice.limit_us(),
            from_us: s.kept_from_us(),
            last_end_us: s.last.map(|l| l.end_us),
            above_since_us: s.above_since,
        })
    }

    /// One reading. `sink` is called if it changes what is said of its slice.
    pub fn on_reading(&mut self, r: &Reading, mut sink: impl FnMut(Change)) {
        self.stats.readings += 1;
        let Some(slot) = self.slots.iter_mut().flatten().find(|s| s.slice.holds(r.centre_hz, r.width_hz)) else {
            self.stats.outside += 1;
            return;
        };
        if r.window_us == 0 || r.window_us as u64 > PART_US || r.on_air_pm.is_some_and(|pm| pm > 1_000) {
            self.stats.refused += 1;
            return;
        }
        match slot.boot {
            Some(boot) if r.boot < boot => {
                self.stats.out_of_order += 1;
                return;
            }
            Some(boot) if r.boot > boot => {
                // a new clock: nothing counted on the old one can be set beside it
                self.stats.restarts += 1;
                let was_above = slot.above_since.is_some();
                slot.begin_again();
                if was_above {
                    self.stats.no_longer += 1;
                    sink(Change::NoLonger(NoLonger { slice: slot.slice, boot: r.boot, on_air_us: 0, at_us: r.start_us, restarted: true }));
                }
            }
            _ => {}
        }
        slot.boot = Some(r.boot);

        let same_window = slot.last.filter(|l| l.start_us == r.start_us);
        if same_window.is_none() && slot.last.is_some_and(|l| r.start_us < l.end_us) {
            self.stats.out_of_order += 1;
            return;
        }
        let part = r.start_us / PART_US;
        if slot.newest.saturating_sub(part) >= PARTS as u64 {
            self.stats.too_old += 1;
            return;
        }
        slot.advance(part);
        match r.on_air_pm {
            None => self.stats.not_measured += 1,
            Some(pm) => {
                let on_air_us = (r.window_us as u64 * pm as u64 / 1_000) as u32;
                let end_us = r.start_us.saturating_add(r.window_us as u64);
                let (counted, end_us) = match same_window {
                    Some(l) => (l.on_air_us, l.end_us.max(end_us)),
                    None => (0, end_us),
                };
                // the larger of the spans of one window, once
                slot.parts[(part % PARTS as u64) as usize] += on_air_us.saturating_sub(counted);
                slot.last = Some(Last { start_us: r.start_us, end_us, on_air_us: on_air_us.max(counted) });
            }
        }
        Self::say(&self.cfg, slot, &mut self.stats, r.boot, r.start_us, &mut sink);
    }

    /// The unit's clock reads `mono_us` in boot `boot`, with or without a reading: parts
    /// older than the hour are let go. `sink` is called for a slice whose sum is
    /// thereby no longer above. Any other boot is left alone.
    pub fn on_time(&mut self, boot: u32, mono_us: u64, mut sink: impl FnMut(Change)) {
        for slot in self.slots.iter_mut().flatten().filter(|s| s.boot == Some(boot)) {
            slot.advance(mono_us / PART_US);
            Self::say(&self.cfg, slot, &mut self.stats, boot, mono_us, &mut sink);
        }
    }

    fn say(cfg: &Config, slot: &mut Slot, stats: &mut Stats, boot: u32, at_us: u64, sink: &mut impl FnMut(Change)) {
        let (on_air_us, limit_us) = (slot.on_air_us(), slot.slice.limit_us());
        match slot.above_since {
            None if on_air_us > limit_us * cfg.factor as u64 => {
                let from_us = slot.kept_from_us();
                slot.above_since = Some(from_us);
                stats.above += 1;
                let until_us = slot.last.map_or(at_us, |l| l.end_us);
                sink(Change::Above(Above { slice: slot.slice, boot, on_air_us, limit_us, from_us, until_us }));
            }
            Some(_) if on_air_us <= limit_us => {
                slot.above_since = None;
                stats.no_longer += 1;
                sink(Change::NoLonger(NoLonger { slice: slot.slice, boot, on_air_us, at_us, restarted: false }));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests;
