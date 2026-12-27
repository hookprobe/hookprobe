// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The firings of a recording held against what was said to be on air.
//!
//! Whoever makes a recording knows what they switched on, on which band and when. Each
//! such statement is an [`Expected`]. The score counts, window by window:
//!
//! - for each statement, the windows that lay wholly inside its stretch, and how many of
//!   them its rule fired in;
//! - the firings no statement accounts for;
//! - the windows, and the time, in which nothing was said to be on air.
//!
//! **What it cannot do.** A statement is the caller's word: a transmitter that was said
//! to be on and was not gives windows without a firing, and one left on by mistake gives
//! firings nothing accounts for, and the score cannot tell either from a fault of the
//! rules. A firing is matched by its rule, its band and its window, so two emitters of
//! one rule on one band are one to it. The windows are the pipeline's; a window that a
//! stretch begins or ends in counts for neither side. And these are counts from one
//! recording: dividing one by another gives that recording's figure and no more.

use crate::{slot, SOURCES};
use rf_evidence::Source;
use spectrum_ingest::Event;

/// A statement by the person who made the recording: an emitter this rule should fire
/// on was on air over this stretch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    pub source: Source,
    /// The stretch, on the clock the events are on, microseconds.
    pub from_us: u64,
    pub until_us: u64,
    /// The band it was on, Hz, if the firing is to be held to it: a firing whose band
    /// does not meet this one is not accounted for by this statement.
    pub band_hz: Option<(u64, u64)>,
}

/// What was found for one statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Found {
    /// Windows that lay wholly inside the stretch.
    pub windows: u32,
    /// Of those, the ones the rule fired in.
    pub fired: u32,
    /// The end of the first of them: when a reader of the events first knew.
    pub first_fired_us: Option<u64>,
}

/// Firings waiting for the report of their window. A window gives at most eight groups
/// and the steady path follows eight spans, each of which can fire one of two rules.
const PENDING: usize = 24;

/// The score of one recording against up to `E` statements.
#[derive(Debug, Clone)]
pub struct Score<const E: usize> {
    expected: [Option<Expected>; E],
    found: [Found; E],
    pending: [Option<(Source, u64, u64)>; PENDING],
    /// Firings no statement accounts for, by source; see [`slot`].
    pub unaccounted: [u32; SOURCES],
    /// Windows that met no statement's stretch, and how long they lasted together.
    pub quiet_windows: u32,
    pub quiet_us: u64,
    /// Windows a stretch began or ended in. They count for neither side.
    pub edge_windows: u32,
    /// Firings that could not be held for their window's report. Not expected.
    pub not_scored: u32,
}

impl<const E: usize> Score<E> {
    /// `None` if there are more statements than places, or one ends before it begins.
    pub fn new(expected: &[Expected]) -> Option<Self> {
        if expected.len() > E || expected.iter().any(|x| x.until_us < x.from_us || x.band_hz.is_some_and(|(low, high)| high < low)) {
            return None;
        }
        let mut held = [None; E];
        for (place, x) in held.iter_mut().zip(expected) {
            *place = Some(*x);
        }
        Some(Score { expected: held, found: [Found::default(); E], pending: [None; PENDING], unaccounted: [0; SOURCES], quiet_windows: 0, quiet_us: 0, edge_windows: 0, not_scored: 0 })
    }

    /// The statements and what was found for each, in the order they were given.
    pub fn found(&self) -> impl Iterator<Item = (Expected, Found)> + '_ {
        self.expected.iter().zip(&self.found).filter_map(|(x, f)| x.map(|x| (x, *f)))
    }

    /// Every event of the recording, in the order the pipeline reported it.
    pub fn on_event(&mut self, event: &Event) {
        let around = |centre: u64, width: u32| (centre.saturating_sub(width as u64 / 2), centre.saturating_add(width as u64 / 2));
        match event {
            Event::Detection(d) => {
                let band = d.evidence.emitter.map_or((0, u64::MAX), |m| (m.band_low_hz, m.band_high_hz));
                self.firing(d.evidence.source, band);
            }
            Event::Steady(s) => self.firing(s.evidence.source, around(s.found.centre_hz, s.found.width_hz)),
            Event::Periodic(p) => self.firing(p.evidence.source, around(p.found.centre_hz, p.found.width_hz)),
            Event::Window(w) => self.window(w.window.start_us, w.window.start_us.saturating_add(w.window.length_us as u64)),
            Event::Span(_) | Event::ReceptionDegraded(_) | Event::ReceptionRestored(_) => {}
        }
    }

    /// A rule fired on the band from `band.0` to `band.1`, Hz, in the window whose report
    /// has not yet come. [`on_event`](Self::on_event) calls this for the pipeline's
    /// events; it is open for firings that reach the caller another way.
    pub fn firing(&mut self, source: Source, band: (u64, u64)) {
        match self.pending.iter_mut().find(|p| p.is_none()) {
            Some(place) => *place = Some((source, band.0, band.1)),
            None => self.not_scored += 1,
        }
    }

    /// A window from `start` to `end`, microseconds, has been reported: the firings held
    /// since the last one are settled against it.
    pub fn window(&mut self, start: u64, end: u64) {
        let pending = core::mem::replace(&mut self.pending, [None; PENDING]);
        let meets = |x: &Expected| x.from_us < end && start < x.until_us;
        let inside = |x: &Expected| x.from_us <= start && end <= x.until_us;
        let accounts = |x: &Expected, (source, low, high): (Source, u64, u64)| x.source == source && x.band_hz.is_none_or(|(l, h)| l <= high && low <= h);

        for firing in pending.iter().flatten() {
            let accounted = self.expected.iter().flatten().any(|x| meets(x) && accounts(x, *firing));
            self.unaccounted[slot(firing.0)] += !accounted as u32;
        }
        for (x, found) in self.expected.iter().zip(self.found.iter_mut()) {
            let Some(x) = x else { continue };
            if inside(x) {
                found.windows += 1;
                if pending.iter().flatten().any(|f| accounts(x, *f)) {
                    found.fired += 1;
                    found.first_fired_us.get_or_insert(end);
                }
            }
        }
        if !self.expected.iter().flatten().any(meets) {
            self.quiet_windows += 1;
            self.quiet_us += end.saturating_sub(start);
        } else if !self.expected.iter().flatten().any(inside) {
            self.edge_windows += 1;
        }
    }
}
