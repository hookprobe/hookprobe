// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The two rules, for spans that were measured somewhere else.
//!
//! A sensor unit that has spectra can do the measuring: run a [`Detector`](crate::Detector)
//! and send each [`Span`] it reports. What a node then needs is the other half: follow
//! the spans from window to window and apply the rules, with the node's thresholds and
//! not the unit's. That half is the [`Follower`].
//!
//! Fed every span of a detector, in the order the detector reported them, it comes to the
//! same detections as that detector: both judge with the same code. The difference is in
//! what can go missing on the way. A span that never arrives is a window nothing is known
//! of, so the count of windows in a row starts again with the next one that does.

use crate::{plan_of, thresholds_ok, Config, ConfigError, Event, Row, Span};

/// What [`Follower::span`] did with a span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Taken {
    /// It is the next window of a span being followed.
    Continued,
    /// It is followed from this window on: it was not there in the window before, or
    /// that window's span never arrived.
    Fresh,
    /// It was reported and is not followed: every place holds a span that is still
    /// current. Counted by the caller.
    NoRoom,
    /// Its window began before one already taken. Nothing was reported and nothing
    /// changed.
    Late,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    row: Row,
    centre_hz: u64,
    width_hz: u32,
    /// The last window it was seen in: its start and its end.
    start_us: u64,
    end_us: u64,
}

/// Follows up to `M` spans measured elsewhere and applies the rules to them.
///
/// Of the [`Config`] it uses the frame period, the two tolerances for "the same span",
/// the duty limits, the counts of windows and of starts, the widest span ruled on, the
/// period tolerance and the plans. The geometry of the spectra and the thresholds that
/// find a span are the measuring side's and are not read.
#[derive(Debug, Clone)]
pub struct Follower<const M: usize> {
    cfg: Config,
    slots: [Option<Slot>; M],
    /// Start of the newest window a span has been taken from.
    newest_us: Option<u64>,
}

impl<const M: usize> Follower<M> {
    /// Refused for a frame period of zero ([`ConfigError::Geometry`]) and for the
    /// thresholds a [`Detector`](crate::Detector) refuses ([`ConfigError::Threshold`]).
    pub fn new(cfg: Config) -> Result<Self, ConfigError> {
        if cfg.frame_us == 0 {
            return Err(ConfigError::Geometry);
        }
        if !thresholds_ok(&cfg) {
            return Err(ConfigError::Threshold);
        }
        Ok(Follower { cfg, slots: [None; M], newest_us: None })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Forget everything: for when the measuring side's clock starts again.
    pub fn reset(&mut self) {
        self.slots = [None; M];
        self.newest_us = None;
    }

    /// One span of the window that began at `span.window_start_us` and lasted
    /// `window_us`, as it was measured. The count of windows in `span` is not read: the
    /// follower counts the windows it was given. `sink` gets the span with that count,
    /// then at most one of the two rules.
    ///
    /// A span continues one being followed if that one's last window ended where this
    /// window begins, to within a frame, and centre and width are within the tolerances;
    /// of several, the nearest in centre. Hand the spans of one window over in the order
    /// they were reported.
    pub fn span(&mut self, mut span: Span, window_us: u32, mut sink: impl FnMut(Event)) -> Taken {
        let start = span.window_start_us;
        let frame = self.cfg.frame_us as u64;
        if self.newest_us.is_some_and(|newest| start.saturating_add(frame) < newest) {
            return Taken::Late;
        }
        self.newest_us = Some(self.newest_us.map_or(start, |newest| newest.max(start)));
        let end = start.saturating_add(window_us as u64);

        let mut best: Option<usize> = None;
        for (k, slot) in self.slots.iter().enumerate() {
            let Some(s) = slot else { continue };
            // (one already given a span of this window began with it, and is not a candidate)
            if s.start_us >= start || s.end_us.abs_diff(start) > frame {
                continue;
            }
            let d = s.centre_hz.abs_diff(span.centre_hz);
            if d > self.cfg.centre_tolerance_hz as u64 || s.width_hz.abs_diff(span.width_hz) > self.cfg.width_tolerance_hz {
                continue;
            }
            if best.is_none_or(|b| self.slots[b].is_some_and(|held| d < held.centre_hz.abs_diff(span.centre_hz))) {
                best = Some(k);
            }
        }

        let plan = plan_of(&self.cfg, span.centre_hz, span.width_hz);
        let (mut row, taken) = match best.and_then(|k| self.slots[k]) {
            Some(s) => (s.row, Taken::Continued),
            None => (Row::new(start), Taken::Fresh),
        };
        let fired = row.take(&self.cfg, &mut span, plan);
        let held = Slot { row, centre_hz: span.centre_hz, width_hz: span.width_hz, start_us: start, end_us: end };
        // A place is free if it is empty, or its span was not seen in this window or the
        // one before: that span is over.
        let place = match best {
            Some(k) => Some(k),
            None => self.slots.iter().position(|slot| slot.is_none_or(|s| s.end_us.saturating_add(frame) < start)),
        };
        let taken = match place {
            Some(k) => {
                self.slots[k] = Some(held);
                taken
            }
            None => Taken::NoRoom,
        };
        sink(Event::Span(span));
        if let Some(e) = fired {
            sink(e);
        }
        taken
    }
}
