// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # spectrum-ingest
//!
//! The Layer-3 crates as one pipeline, the way `rid-ingest` is for Layer 1. A caller
//! hands it power spectra one frame at a time and gets back four kinds of event:
//!
//! ```text
//! spectra ─┬→ burst-extract → window of bursts → burst-sorter → detectors ─┬→ events
//!          └→ steady-detector ─────────────────────────────────────────────┘
//! ```
//!
//! | Event | What it states | Stage in the RF evidence schema |
//! |---|---|---|
//! | [`Event::Window`] | What was measured in one window of time: mean level, noise floor, how many bursts, how many were lost | Observation (a band aggregate) |
//! | [`Event::Detection`] | A rule fired on that window's bursts, with the rule, its confidence and the window it fired on | Detection |
//! | [`Event::Span`] / [`Event::Steady`] / [`Event::Periodic`] | A stretch of the band was occupied, with its share of time on air; the rule for one that never pauses fired; the rule for one that switches on and off at a fixed period fired | Observation / Detection / Detection |
//! | [`Event::ReceptionDegraded`] / [`Event::ReceptionRestored`] | The band's noise floor left, or returned to, the range it was calibrated for | The fact behind the schema's operational condition OP-12 |
//!
//! Time is cut into windows that do not overlap. When a window ends, its bursts are
//! sorted into per-emitter groups, each group is offered to the detectors, and the window
//! is reported. A window also ends early when its burst list is full.
//!
//! The two paths split what is on air between them. A packet is a burst, and goes to the
//! hopping detectors. What stays on air is not a burst (the extractor only counts it, as
//! `carriers`), and goes to `steady-detector`, which reads the same frames, keeps its own
//! windows counted in frames, and follows a span from one of them to the next.
//!
//! ## What it does not do
//!
//! - **It raises no alert and writes no record.** Those belong to the kernel's rule path.
//!   This crate produces values for that path to judge.
//! - **It does not follow a hopping emitter from one window to the next.** One that
//!   stays on air fires once per window. Deciding that two firings are the same activity
//!   is a correlator's work (the schema's Hypothesis stage), and a measured signal
//!   signature must never be used as a key for a device. A steady emitter is followed, by
//!   where it sits in the band and for as long as it stays; that makes it one span of the
//!   band, not a device.
//! - **[`finish`](Ingest::finish) does not report the steady detector's window in
//!   progress.** A share of time on air over part of a window is not a measurement.
//! - **A reception event says the floor is outside its range and nothing else** — not
//!   why, and not who. The schema fixes the wording as "reception degraded in band X".
//! - The noise floor follows a sudden rise only after a delay (the extractor first treats
//!   the rise as a signal), so a reception event lags the change by a window or more.
//! - **A frame's time is taken as stated.** A window ends when a frame is stamped a
//!   window's length after the window's first frame, or when its list of bursts is full.
//!   A clock that steps back makes the window it steps back in longer, counted in frames;
//!   at the end of the time counter times stay at its end and the window in progress
//!   stays open. Neither stops the pipeline, and neither is reported.
//! - **Tested on synthetic spectra only**, like the crates underneath it.
//!
//! `no_std`, no heap, integer arithmetic only.

pub use burst_extract::{Burst, FrameError};
use burst_extract::{Extractor, Stats, Window, WARMUP_FRAMES};
pub use burst_sorter::Group;
pub use rf_evidence::RfEvidence;
use rf_evidence::Provenance;
pub use steady_detector::{Periodic, Span, Steady};

/// Spans of the band the steady detector follows at once. More than that in one window
/// are still measured, and counted as lost: no rule can fire on a span that is not followed.
pub const STEADY_TRACKS: usize = 8;

/// How the pipeline is set up.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// The spectrum geometry and the extractor's thresholds.
    pub spectrum: burst_extract::Config,
    /// The enrolled sensor these spectra come from.
    pub sensor_id: u32,
    /// How far off the sensor's clock may be, microseconds. One frame period is added
    /// to it on every detection, because a burst's time is good to one frame.
    pub clock_uncertainty_us: u32,
    /// Length of one analysis window, microseconds.
    pub window_us: u32,
    pub sorter: burst_sorter::Config,
    pub elrs: elrs_detector::Config,
    pub hopper: hop_detector::Config,
    /// A burst more than this many times as wide as the middle one of its group is set
    /// aside before the group goes to the rules. 0: none is. See [`classify_window_wide`].
    pub width_outlier: u8,
    /// The detector for emitters that stay on air, or `None` to leave it out. Its three
    /// geometry fields are overwritten from `spectrum`, so they cannot disagree. Its
    /// window is counted in frames and is its own; by default both are 400 ms.
    pub steady: Option<steady_detector::Config>,
    /// The range the band's mean noise floor was calibrated to lie in, tenths of a dB.
    /// `None`: no calibration, so no reception events.
    pub floor_range_db10: Option<(i16, i16)>,
    /// How long the floor must stay outside that range before it is reported, microseconds.
    pub degraded_after_us: u32,
}

impl Config {
    /// Defaults for everything but the spectrum and the sensor.
    pub fn new(spectrum: burst_extract::Config, sensor_id: u32, clock_uncertainty_us: u32) -> Self {
        Config {
            spectrum,
            sensor_id,
            clock_uncertainty_us,
            window_us: 400_000,
            sorter: burst_sorter::Config::default(),
            elrs: elrs_detector::Config::default(),
            hopper: hop_detector::Config::default(),
            width_outlier: DEFAULT_WIDTH_OUTLIER,
            steady: Some(steady_detector::Config::new(spectrum.first_bin_hz, spectrum.bin_hz, spectrum.frame_us)),
            floor_range_db10: None,
            degraded_after_us: 5_000_000,
        }
    }
}

/// Which window something refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowRef {
    /// Counts windows since the pipeline was made.
    pub seq: u32,
    /// Time of the window's first frame, microseconds.
    pub start_us: u64,
    pub length_us: u32,
}

/// What was measured in one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowReport {
    pub window: WindowRef,
    /// Frames read.
    pub frames: u32,
    /// Mean of every bin's level over the window, tenths of a dB.
    pub mean_level_db10: i16,
    /// Mean of the learned noise floors at the end of the window, tenths of a dB.
    pub floor_db10: i16,
    /// Bursts in the window's list.
    pub bursts: u16,
    /// Per-emitter groups the sorter found.
    pub groups: u8,
    /// Bursts that fitted no group.
    pub unassigned: u16,
    /// Groups a detector recognised; one [`Event::Detection`] was sent for each.
    pub detections: u8,
    /// Energy seen in too few frames to count as a burst.
    pub too_short: u32,
    /// Transmissions too long to be bursts.
    pub carriers: u32,
    /// Bursts lost, and occupied spans measured but not followed, because a fixed-size
    /// table was full.
    pub lost: u32,
    /// Bursts of a group that were far wider than the group's others and were not shown
    /// to the rules.
    pub set_aside: u16,
    /// Occupied spans the steady detector reported while this window was open; one
    /// [`Event::Span`] was sent for each. Its windows are its own, so this counts the
    /// ones that ended in this window.
    pub occupied_spans: u16,
    /// Of those, the ones its rule fired on; one [`Event::Steady`] was sent for each.
    pub steady: u16,
    /// Of those, the ones its second rule fired on; one [`Event::Periodic`] was sent for
    /// each.
    pub periodic: u16,
}

/// A rule fired on one group of a window's bursts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Detection {
    /// The window whose bursts it fired on.
    pub window: WindowRef,
    /// The group of bursts within that window.
    pub group: Group,
    /// Rule, confidence, band and timing, as every layer reports them.
    pub evidence: RfEvidence,
}

/// The steady-emitter rule fired on a span of the band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SteadyDetection {
    /// Where, how wide, how long on air, and for how many windows.
    pub found: Steady,
    /// Rule, confidence and band, as every layer reports them. It names no protocol.
    pub evidence: RfEvidence,
}

/// The periodic-emitter rule fired on a span of the band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeriodicDetection {
    /// Where, how wide, its period, and for how many windows it has kept it.
    pub found: Periodic,
    /// Rule, confidence, band and period, as every layer reports them. It names no
    /// protocol.
    pub evidence: RfEvidence,
}

/// The band's mean noise floor against its calibrated range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reception {
    /// The band the spectra cover, Hz.
    pub low_hz: u64,
    pub high_hz: u64,
    /// The mean floor now, tenths of a dB.
    pub floor_db10: i16,
    /// Start of the first window in which the floor was outside its range.
    pub since_us: u64,
    /// End of the window in which this was established.
    pub at_us: u64,
}

/// What the pipeline reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Event {
    /// A rule fired. Sent before the report of the window it belongs to.
    Detection(Detection),
    /// A stretch of the band was occupied over one of the steady detector's windows,
    /// steady or not. A measurement, sent before the report of the window it ended in.
    Span(Span),
    /// The steady-emitter rule fired. Sent after the span it fired on.
    Steady(SteadyDetection),
    /// The periodic-emitter rule fired. Sent after the span it fired on.
    Periodic(PeriodicDetection),
    /// A window ended.
    Window(WindowReport),
    /// The noise floor has been outside its calibrated range for the configured time.
    ReceptionDegraded(Reception),
    /// It is back inside the range.
    ReceptionRestored(Reception),
}

/// The settings of the step from one window's bursts to rule firings.
#[derive(Debug, Clone, Copy)]
pub struct Rules<'a> {
    pub sorter: &'a burst_sorter::Config,
    pub elrs: &'a elrs_detector::Config,
    pub hopper: &'a hop_detector::Config,
    /// A burst more than this many times as wide as the middle one of its group is set
    /// aside before the group goes to the rules. 0: none is.
    pub width_outlier: u8,
}

/// The factor [`Config::new`] sets: a packet of 800 kHz among packets of 800 kHz stays, a
/// transmission of 20 MHz that fell on their lattice does not. Chosen by hand.
pub const DEFAULT_WIDTH_OUTLIER: u8 = 4;

/// What that step made of one window's bursts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classified {
    /// Per-emitter groups the sorter found.
    pub groups: u8,
    /// Bursts that fitted no group.
    pub unassigned: u16,
    /// Groups a detector recognised; `sink` was called once for each.
    pub detections: u8,
    /// Bursts of a group that were set aside for their width.
    pub set_aside: u16,
}

/// One window's bursts, in time order, through the sorter and the detectors: the step
/// [`Ingest`] takes when a window ends, for a caller whose bursts do not come from
/// spectra it read itself (a sensor unit that sends its bursts as records, for one).
/// `provenance` is asked for the receive time of a group's first burst. At most
/// [`burst_sorter::MAX_BURSTS`] bursts are examined. No burst's width is known, so none
/// is set aside for it.
pub fn classify_window(bursts: &[Burst], window: WindowRef, rules: &Rules<'_>, provenance: impl Fn(u64) -> Provenance, sink: impl FnMut(Detection)) -> Classified {
    classify_window_wide(bursts, &[], window, rules, provenance, sink)
}

/// [`classify_window`] for bursts whose bandwidth is known: `widths_hz[i]` is that of
/// `bursts[i]`, 0 or absent where it is not.
///
/// The sorter and the rules take a burst as a time and a frequency. A packet that
/// overlaps a wide transmission is measured as one wide burst, centred wherever the two
/// together are, and a wide transmission can begin on a link's lattice by chance. Either
/// stands in a group as a packet on a frequency the link never used. So, once the sorter
/// has made its groups, a burst more than [`Rules::width_outlier`] times as wide as the
/// middle one of its group is set aside, and the rules are shown the rest.
///
/// - The measure is the group's own, so a link of wide packets keeps them.
/// - At least half of a group is always shown.
/// - [`Detection::group`] is the sorter's account and counts the bursts set aside.
/// - The sorter itself sees every burst: a wide transmission can still take a place on a
///   lattice or in the list.
pub fn classify_window_wide(
    bursts: &[Burst],
    widths_hz: &[u32],
    window: WindowRef,
    rules: &Rules<'_>,
    provenance: impl Fn(u64) -> Provenance,
    mut sink: impl FnMut(Detection),
) -> Classified {
    let sorted = burst_sorter::sort(bursts, rules.sorter);
    let mut scratch = [Burst { t_us: 0, freq_hz: 0 }; burst_sorter::MAX_BURSTS];
    let mut known = [0u32; burst_sorter::MAX_BURSTS];
    let (mut detections, mut set_aside) = (0u8, 0u16);
    let width = |i: usize| widths_hz.get(i).copied().filter(|w| *w > 0);
    for (g, group) in sorted.groups().iter().enumerate() {
        let members = || (0..sorted.examined()).filter(|i| sorted.group_of(*i) == Some(g as u8));
        // the widest a burst of this group may be: a multiple of its middle width
        let mut k = 0;
        for w in members().filter_map(width) {
            known[k] = w;
            k += 1;
        }
        known[..k].sort_unstable();
        let limit = (k > 0 && rules.width_outlier > 0).then(|| known[(k - 1) / 2] as u64 * rules.width_outlier as u64);
        let mut n = 0;
        for i in members() {
            if limit.is_some_and(|limit| width(i).is_some_and(|w| w as u64 > limit)) {
                set_aside += 1;
            } else {
                scratch[n] = bursts[i];
                n += 1;
            }
        }
        let Some(found) = hop_detector::classify(&scratch[..n], rules.elrs, rules.hopper) else { continue };
        detections += 1;
        sink(Detection { window, group: *group, evidence: rf_evidence::from_classification(&found, provenance(scratch[0].t_us)) });
    }
    Classified { groups: sorted.groups().len() as u8, unassigned: sorted.unassigned() as u16, detections, set_aside }
}

/// The pipeline, over spectra of `N` bins and windows of at most `M` bursts.
pub struct Ingest<const N: usize, const M: usize> {
    cfg: Config,
    extractor: Extractor<N>,
    steady: Option<steady_detector::Detector<N, STEADY_TRACKS>>,
    steady_spans: u16,
    steady_fired: u16,
    periodic_fired: u16,
    steady_lost: u32,
    window: Window<M>,
    seq: u32,
    window_start: Option<u64>,
    last_frame_us: u64,
    frames: u32,
    level_sum: i64,
    stats_at_open: Stats,
    window_dropped_at_open: u32,
    out_of_range_since: Option<u64>,
    degraded_reported: bool,
}

impl<const N: usize, const M: usize> Ingest<N, M> {
    /// `None` if the spectrum geometry is unusable, the window length is zero, `M` is
    /// zero or more than the sorter examines ([`burst_sorter::MAX_BURSTS`]), or the
    /// steady detector is asked for and refuses its setup (it needs between
    /// [`steady_detector::MIN_BINS`] and [`steady_detector::MAX_BINS`] bins).
    pub fn new(mut cfg: Config) -> Option<Self> {
        if M == 0 || M > burst_sorter::MAX_BURSTS || cfg.window_us == 0 {
            return None;
        }
        let steady = match cfg.steady.as_mut() {
            Some(s) => {
                (s.first_bin_hz, s.bin_hz, s.frame_us) = (cfg.spectrum.first_bin_hz, cfg.spectrum.bin_hz, cfg.spectrum.frame_us);
                Some(steady_detector::Detector::new(*s).ok()?)
            }
            None => None,
        };
        Some(Ingest {
            cfg,
            extractor: Extractor::new(cfg.spectrum)?,
            steady,
            steady_spans: 0,
            steady_fired: 0,
            periodic_fired: 0,
            steady_lost: 0,
            window: Window::default(),
            seq: 0,
            window_start: None,
            last_frame_us: 0,
            frames: 0,
            level_sum: 0,
            stats_at_open: Stats::default(),
            window_dropped_at_open: 0,
            out_of_range_since: None,
            degraded_reported: false,
        })
    }

    /// Read one frame taken at `t_us`: `bins[i]` is the level of bin `i` in tenths of a
    /// dB. `sink` is called for every event this frame completes.
    pub fn push_frame(&mut self, t_us: u64, bins: &[i16], mut sink: impl FnMut(Event)) -> Result<(), FrameError> {
        if bins.len() != N {
            return Err(FrameError::WrongLength);
        }
        if let Some(start) = self.window_start {
            if t_us.saturating_sub(start) >= self.cfg.window_us as u64 {
                self.close(t_us, &mut sink);
            }
        }
        self.window_start.get_or_insert(t_us);

        let window = &mut self.window;
        self.extractor.push(t_us, bins, |e| window.push_wide(e.burst(), e.bandwidth_hz))?;
        self.frames += 1;
        self.level_sum += bins.iter().map(|&b| b as i64).sum::<i64>();
        self.last_frame_us = t_us;

        if let Some(det) = self.steady.as_mut() {
            let provenance = |at_us| Provenance {
                sensor_id: self.cfg.sensor_id,
                rx_time_us: at_us,
                time_uncertainty_us: self.cfg.clock_uncertainty_us.saturating_add(self.cfg.spectrum.frame_us),
            };
            let (spans, fired, lost) = (&mut self.steady_spans, &mut self.steady_fired, &mut self.steady_lost);
            let periodic = &mut self.periodic_fired;
            let pushed = det.push_frame(t_us, bins, |e| match e {
                steady_detector::Event::Span(s) => {
                    *spans = spans.saturating_add(1);
                    sink(Event::Span(s));
                }
                steady_detector::Event::Detection(found) => {
                    *fired = fired.saturating_add(1);
                    let evidence = rf_evidence::from_steady(&found, provenance(found.window_start_us));
                    sink(Event::Steady(SteadyDetection { found, evidence }));
                }
                steady_detector::Event::Periodic(found) => {
                    *periodic = periodic.saturating_add(1);
                    let evidence = rf_evidence::from_periodic(&found, provenance(found.window_start_us));
                    sink(Event::Periodic(PeriodicDetection { found, evidence }));
                }
                steady_detector::Event::Window(w) => *lost = lost.saturating_add(w.lost as u32),
            });
            if pushed.is_err() {
                return Err(FrameError::WrongLength);
            }
        }

        if self.window.is_full() {
            self.close(t_us.saturating_add(self.cfg.spectrum.frame_us as u64), &mut sink);
        }
        Ok(())
    }

    /// Frames since the pipeline was made in which the whole band rose and no burst was
    /// looked for ([`burst_extract::Config::band_rise_db10`]): time the hop rules did not
    /// watch.
    pub fn passed_over(&self) -> u64 {
        self.extractor.stats().passed_over
    }

    /// End the capture: close every open burst and report the window in progress.
    pub fn finish(&mut self, mut sink: impl FnMut(Event)) {
        let window = &mut self.window;
        self.extractor.flush(|e| window.push_wide(e.burst(), e.bandwidth_hz));
        if self.window_start.is_some() && self.frames > 0 {
            self.close(self.last_frame_us.saturating_add(self.cfg.spectrum.frame_us as u64), &mut sink);
        }
    }

    /// End the window in progress at `end_us`: detect, report, and start afresh.
    fn close(&mut self, end_us: u64, sink: &mut impl FnMut(Event)) {
        let Some(start_us) = self.window_start.take() else { return };
        let wref = WindowRef { seq: self.seq, start_us, length_us: core::cmp::min(end_us.saturating_sub(start_us), u32::MAX as u64) as u32 };
        self.seq = self.seq.wrapping_add(1);

        // bursts → per-emitter groups → detectors
        let bursts = self.window.as_slice();
        let uncertainty_us = self.cfg.clock_uncertainty_us.saturating_add(self.cfg.spectrum.frame_us);
        let provenance = |rx_time_us| Provenance { sensor_id: self.cfg.sensor_id, rx_time_us, time_uncertainty_us: uncertainty_us };
        let rules = Rules { sorter: &self.cfg.sorter, elrs: &self.cfg.elrs, hopper: &self.cfg.hopper, width_outlier: self.cfg.width_outlier };
        let classified = classify_window_wide(bursts, self.window.widths(), wref, &rules, provenance, |d| sink(Event::Detection(d)));

        // what was measured
        let now = self.extractor.stats();
        let then = self.stats_at_open;
        let floor = self.extractor.floor_mean_db10();
        let readings = self.frames as i64 * N as i64;
        sink(Event::Window(WindowReport {
            window: wref,
            frames: self.frames,
            mean_level_db10: self.level_sum.checked_div_euclid(readings).unwrap_or(0) as i16,
            floor_db10: floor,
            bursts: bursts.len() as u16,
            groups: classified.groups,
            unassigned: classified.unassigned,
            detections: classified.detections,
            too_short: now.too_short - then.too_short,
            carriers: now.carriers - then.carriers,
            lost: (now.dropped - then.dropped) + (self.window.dropped() - self.window_dropped_at_open) + self.steady_lost,
            set_aside: classified.set_aside,
            occupied_spans: self.steady_spans,
            steady: self.steady_fired,
            periodic: self.periodic_fired,
        }));
        (self.steady_spans, self.steady_fired, self.periodic_fired, self.steady_lost) = (0, 0, 0, 0);

        self.reception(floor, start_us, end_us, sink);

        self.window.clear();
        self.frames = 0;
        self.level_sum = 0;
        self.stats_at_open = now;
        self.window_dropped_at_open = self.window.dropped();
    }

    /// Compare the floor with its calibrated range, once it has been learned.
    fn reception(&mut self, floor: i16, start_us: u64, end_us: u64, sink: &mut impl FnMut(Event)) {
        let Some((low, high)) = self.cfg.floor_range_db10 else { return };
        if self.extractor.stats().frames <= WARMUP_FRAMES as u64 {
            return;
        }
        let s = &self.cfg.spectrum;
        let half = s.bin_hz as u64 / 2;
        let band = |since_us| Reception {
            low_hz: s.first_bin_hz.saturating_sub(half),
            high_hz: s.first_bin_hz + (N as u64 - 1) * s.bin_hz as u64 + half,
            floor_db10: floor,
            since_us,
            at_us: end_us,
        };
        if floor < low || floor > high {
            let since = *self.out_of_range_since.get_or_insert(start_us);
            if !self.degraded_reported && end_us.saturating_sub(since) >= self.cfg.degraded_after_us as u64 {
                self.degraded_reported = true;
                sink(Event::ReceptionDegraded(band(since)));
            }
        } else if let Some(since) = self.out_of_range_since.take() {
            if self.degraded_reported {
                self.degraded_reported = false;
                sink(Event::ReceptionRestored(band(since)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rf_evidence::{Source, Stage};

    const BINS: usize = 64;
    const FRAME_US: u64 = 50;
    const FLOOR: i16 = 300;

    /// 100 kHz bins from 868 MHz, a frame every 50 µs, windows of 200 ms.
    fn cfg() -> Config {
        Config { window_us: 200_000, ..Config::new(burst_extract::Config::new(868_000_000, 100_000, FRAME_US as u32), 7, 20) }
    }

    /// Feed `frames` frames from frame number `from`; `level(frame, bin)` gives each level.
    fn feed<const B: usize, const M: usize>(ing: &mut Ingest<B, M>, from: u64, frames: u64, level: impl Fn(u64, usize) -> i16) -> Vec<Event> {
        let mut out = Vec::new();
        for f in from..from + frames {
            let mut bins = [0i16; B];
            for (i, b) in bins.iter_mut().enumerate() {
                *b = level(f, i);
            }
            ing.push_frame(f * FRAME_US, &bins, |e| out.push(e)).unwrap();
        }
        out
    }

    /// A hopper on no known plan: a 1 ms packet every 4 ms on one of twelve channels
    /// 500 kHz apart, 20 dB above the floor.
    fn hopper(f: u64, i: usize) -> i16 {
        let (packet, phase) = (f / 80, f % 80);
        let channel = (packet.wrapping_mul(2_654_435_761).wrapping_add(packet * packet * 7) >> 3) % 12;
        let first = 2 + channel as usize * 5;
        if f >= 100 && phase < 20 && (first..first + 2).contains(&i) { FLOOR + 200 } else { FLOOR }
    }

    fn detections(events: &[Event]) -> Vec<Detection> {
        events.iter().filter_map(|e| if let Event::Detection(d) = e { Some(*d) } else { None }).collect()
    }
    fn reports(events: &[Event]) -> Vec<WindowReport> {
        events.iter().filter_map(|e| if let Event::Window(w) = e { Some(*w) } else { None }).collect()
    }

    /// The hopper's frames with each frame's time given by `at`, to the end of the capture.
    fn timed(frames: u64, at: impl Fn(u64) -> u64) -> (Vec<Detection>, Vec<WindowReport>) {
        let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
        let mut events = Vec::new();
        for f in 0..frames {
            let mut bins = [0i16; BINS];
            for (i, b) in bins.iter_mut().enumerate() {
                *b = hopper(f, i);
            }
            ing.push_frame(at(f), &bins, |e| events.push(e)).unwrap();
        }
        ing.finish(|e| events.push(e));
        (detections(&events), reports(&events))
    }

    #[test]
    fn a_frame_time_that_goes_back_or_stands_at_the_end_of_the_counter_stops_nothing() {
        // as stated: three windows of 4 000 frames and a little more
        let (dets, wins) = timed(12_100, |f| f * FRAME_US);
        assert_eq!(wins.iter().map(|w| (w.frames, w.window.length_us)).collect::<Vec<_>>(), [(4_000, 200_000), (4_000, 200_000), (4_000, 200_000), (100, 5_000)]);
        assert_eq!(dets.len(), 3);

        // the clock set back 30 ms after 5 000 frames: the window it happens in lasts
        // 600 frames longer, and every frame is still in one window
        let (dets, wins) = timed(12_100, |f| f * FRAME_US - if f >= 5_000 { 30_000 } else { 0 });
        assert_eq!(wins.iter().map(|w| (w.frames, w.window.length_us)).collect::<Vec<_>>(), [(4_000, 200_000), (4_600, 200_000), (3_500, 175_000)]);
        assert_eq!(wins.iter().map(|w| w.window.start_us).collect::<Vec<_>>(), [0, 200_000, 400_000]);
        // the packets after the step are 30 ms earlier, which is half a packet interval
        // off the lattice of those before it: the hopper is two groups in that window
        assert_eq!(dets.iter().map(|d| (d.window.seq, d.group.interval_us)).collect::<Vec<_>>(), [(0, 4_000), (1, 4_000), (1, 4_000), (2, 4_000)]);
        assert!(dets.iter().all(|d| d.evidence.source == Source::UnknownHopper));

        // 300 ms before the end of the counter: one window, then times that stay at the
        // end, where no frame is a window's length after the window's first
        let from = u64::MAX - 300_000;
        let (dets, wins) = timed(12_100, |f| from.saturating_add(f * FRAME_US));
        assert_eq!(wins.iter().map(|w| w.frames).sum::<u32>(), 12_100);
        assert_eq!((wins[0].frames, wins[0].window.start_us, wins[0].window.length_us), (4_000, from, 200_000));
        assert_eq!((wins[1].window.start_us, wins.last().unwrap().window.start_us.saturating_add(wins.last().unwrap().window.length_us as u64)), (from + 200_000, u64::MAX));
        assert_eq!(dets.first().map(|d| d.window.seq), Some(0));

        // a window that fills at the end of the counter ends there: sixteen bursts a
        // window, every frame stamped with the last time there is
        let mut ing = Ingest::<BINS, 16>::new(cfg()).unwrap();
        let mut wins = Vec::new();
        for f in 0..12_100u64 {
            let mut bins = [0i16; BINS];
            bins.iter_mut().enumerate().for_each(|(i, b)| *b = hopper(f, i));
            ing.push_frame(u64::MAX, &bins, |e| if let Event::Window(w) = e { wins.push(w) }).unwrap();
        }
        ing.finish(|e| if let Event::Window(w) = e { wins.push(w) });
        assert_eq!(wins.iter().map(|w| w.frames).sum::<u32>(), 12_100);
        assert!(wins.len() == 10 && wins[..9].iter().all(|w| (w.bursts, w.window.start_us, w.window.length_us) == (16, u64::MAX, 0)), "{wins:?}");

        // a floor outside its range for 200 ms of the 300 ms it must last, and then a
        // clock set back 600 ms: the time it has lasted is none, not a number below zero
        let mut c = cfg();
        (c.floor_range_db10, c.degraded_after_us) = (Some((0, 10)), 300_000);
        let mut ing = Ingest::<BINS, 256>::new(c).unwrap();
        let mut events = Vec::new();
        for f in 0..4_200u64 {
            let t_us = 1_000_000 + f * FRAME_US - if f >= 4_100 { 600_000 } else { 0 };
            ing.push_frame(t_us, &[FLOOR; BINS], |e| events.push(e)).unwrap();
        }
        ing.finish(|e| events.push(e));
        assert_eq!(reports(&events).iter().map(|w| (w.window.start_us, w.window.length_us, w.frames)).collect::<Vec<_>>(), [(1_000_000, 200_000, 4_000), (1_200_000, 0, 200)]);
        assert!(!events.iter().any(|e| matches!(e, Event::ReceptionDegraded(_) | Event::ReceptionRestored(_))));
    }

    #[test]
    fn a_window_s_levels_are_the_same_whatever_the_reference_of_the_levels() {
        // The hopper, with every other bin a tenth of a dB lower so that no mean over the
        // band is a whole number, on references above zero, below it and across it.
        let run = |base: i16| {
            let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
            let events = feed(&mut ing, 0, 8_100, |f, i| hopper(f, i) - FLOOR + base - (i % 2) as i16);
            let wins = reports(&events);
            assert_eq!(wins.len(), 2);
            (wins.iter().map(|w| (w.mean_level_db10 - base, w.floor_db10 - base, w.bursts, w.detections)).collect::<Vec<_>>(), detections(&events).iter().map(|d| d.group).collect::<Vec<_>>())
        };
        let above = run(FLOOR);
        // the floor is half a tenth under the reference and is rounded down; the mean
        // level has the hopper's packets in it, a twentieth of a bin's time at 20 dB
        assert_eq!(above.0.iter().map(|w| (w.1, w.2, w.3)).collect::<Vec<_>>(), [(-1, 48, 1), (-1, 50, 1)]);
        for base in [1, 0, -1, -100, -1_000] {
            assert_eq!(run(base), above, "on a reference {base} tenths of a dB");
        }
    }

    #[test]
    fn a_hopper_fires_once_in_every_window_and_each_window_is_reported() {
        let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
        let events = feed(&mut ing, 0, 12_100, hopper); // three full windows and a little more
        let (dets, wins) = (detections(&events), reports(&events));
        assert_eq!((dets.len(), wins.len()), (3, 3));

        for (k, (d, w)) in dets.iter().zip(&wins).enumerate() {
            let window = WindowRef { seq: k as u32, start_us: k as u64 * 200_000, length_us: 200_000 };
            assert_eq!((d.window, w.window), (window, window));
            assert_eq!((d.evidence.source, d.evidence.stage), (Source::UnknownHopper, Stage::Detection));
            assert_eq!(d.evidence.provenance.sensor_id, 7);
            assert_eq!(d.evidence.provenance.time_uncertainty_us, 20 + 50, "the clock's, plus one frame");
            assert_eq!(d.group.interval_us, 4_000);
            let e = d.evidence.emitter.unwrap();
            assert_eq!((e.rule.name, e.interval_us), ("unknown-frequency-hopper", 4_000));
            assert!(e.confidence_pct <= 40);
            assert!(!d.evidence.raises_threat_alert_alone() && !d.evidence.establishes_identity());

            assert_eq!((w.frames, w.detections, w.groups, w.unassigned, w.lost), (4_000, 1, 1, 0, 0));
            assert!((48..=50).contains(&w.bursts), "about one packet every 4 ms: {}", w.bursts);
            assert_eq!(w.floor_db10, FLOOR);
        }
        // a detection is sent before the report of its window
        assert!(matches!(events[0], Event::Detection(_)) && matches!(events[1], Event::Window(_)));
    }

    #[test]
    fn a_quiet_band_is_reported_and_nothing_fires() {
        let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
        let events = feed(&mut ing, 0, 8_100, |_, _| FLOOR);
        assert_eq!(events.len(), 2);
        for w in reports(&events) {
            assert_eq!((w.frames, w.mean_level_db10, w.floor_db10), (4_000, FLOOR, FLOOR));
            assert_eq!((w.bursts, w.groups, w.detections, w.too_short, w.carriers, w.lost), (0, 0, 0, 0, 0, 0));
        }
    }

    #[test]
    fn a_window_ends_early_when_its_burst_list_is_full() {
        let mut ing = Ingest::<BINS, 16>::new(cfg()).unwrap();
        let events = feed(&mut ing, 0, 4_000, hopper);
        let wins = reports(&events);
        assert!(wins.len() >= 2, "{} windows in what would be one", wins.len());
        for (k, w) in wins.iter().enumerate() {
            assert_eq!((w.window.seq, w.bursts, w.lost), (k as u32, 16, 0));
            assert!(w.window.length_us < 200_000);
            assert_eq!(w.detections, 1, "sixteen bursts are still enough for the rule");
        }
        // windows follow each other without overlapping
        assert!(wins.windows(2).all(|p| p[1].window.start_us >= p[0].window.start_us + p[0].window.length_us as u64));
    }

    #[test]
    fn finish_reports_the_window_in_progress() {
        let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
        let mut events = feed(&mut ing, 0, 2_000, hopper); // half a window
        assert!(events.is_empty());
        ing.finish(|e| events.push(e));
        let (dets, wins) = (detections(&events), reports(&events));
        assert_eq!((dets.len(), wins.len()), (1, 1));
        assert_eq!(wins[0].window, WindowRef { seq: 0, start_us: 0, length_us: 100_000 });
        ing.finish(|e| events.push(e));
        assert_eq!(events.len(), 2, "nothing more to report");
    }

    #[test]
    fn the_floor_leaving_its_calibrated_range_is_reported_once_and_so_is_its_return() {
        let mut ing =
            Ingest::<BINS, 256>::new(Config { floor_range_db10: Some((250, 350)), degraded_after_us: 500_000, ..cfg() }).unwrap();
        // 1 s quiet, 2 s with the whole band 15 dB up, 1 s quiet again
        let level = |f: u64, _: usize| if (20_000..60_000).contains(&f) { FLOOR + 150 } else { FLOOR };
        let events = feed(&mut ing, 0, 80_100, level);

        let changes: Vec<&Event> = events.iter().filter(|e| matches!(e, Event::ReceptionDegraded(_) | Event::ReceptionRestored(_))).collect();
        assert_eq!(changes.len(), 2);
        let (Event::ReceptionDegraded(down), Event::ReceptionRestored(up)) = (changes[0], changes[1]) else { panic!("{changes:?}") };
        assert_eq!((down.low_hz, down.high_hz), (867_950_000, 874_350_000));
        assert!(down.floor_db10 > 350 && up.floor_db10 <= 350);
        // established half a second after the floor first read out of range, which is a
        // window or two after the level actually rose at 1.0 s
        assert!((1_000_000..=1_400_000).contains(&down.since_us), "since {}", down.since_us);
        assert!(down.at_us - down.since_us >= 500_000 && down.at_us <= 2_000_000, "at {}", down.at_us);
        assert_eq!(up.since_us, down.since_us);
        assert!((3_000_000..=3_400_000).contains(&up.at_us), "restored at {}", up.at_us);
        // no detection: a raised floor is not an emitter
        assert!(detections(&events).is_empty());
    }

    #[test]
    fn without_a_calibrated_range_there_are_no_reception_events() {
        let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
        let events = feed(&mut ing, 0, 40_100, |f, _| if f >= 20_000 { FLOOR + 150 } else { FLOOR });
        assert!(events.iter().all(|e| matches!(e, Event::Window(_))));
    }

    /// 128 bins: the hopper in the lower half, and from frame 100 a 2 MHz emitter that
    /// never pauses in bins 80 to 99, 20 dB above the floor.
    fn hopper_and_steady(f: u64, i: usize) -> i16 {
        if f >= 100 && (80..100).contains(&i) { FLOOR + 200 } else { hopper(f, i) }
    }

    /// The steady detector's window set to the pipeline's 200 ms: 4000 frames.
    fn cfg_aligned() -> Config {
        let mut c = cfg();
        c.steady.as_mut().unwrap().window_frames = 4_000;
        c
    }

    #[test]
    fn a_steady_emitter_and_a_hopper_in_one_band_are_each_found_by_their_own_path() {
        let mut ing = Ingest::<128, 256>::new(cfg_aligned()).unwrap();
        let events = feed(&mut ing, 0, 24_100, hopper_and_steady); // six windows and a little more
        let wins = reports(&events);
        assert_eq!(wins.len(), 6);

        // the hopper is found as before, in every window
        let dets = detections(&events);
        assert_eq!(dets.len(), 6);
        assert!(dets.iter().all(|d| d.evidence.source == Source::UnknownHopper && d.group.interval_us == 4_000));

        // the emitter is measured in every window, and ruled steady from the fourth on:
        // one window to see it, three to measure it
        let spans: Vec<Span> = events.iter().filter_map(|e| if let Event::Span(s) = e { Some(*s) } else { None }).collect();
        assert_eq!(spans.len(), 6);
        for (k, s) in spans.iter().enumerate() {
            assert_eq!((s.window_start_us, s.centre_hz, s.width_hz, s.clipped), (k as u64 * 200_000, 876_950_000, 2_000_000, false));
            assert_eq!(s.duty_pct, if k == 0 { None } else { Some(100) });
        }
        let fired: Vec<SteadyDetection> = events.iter().filter_map(|e| if let Event::Steady(s) = e { Some(*s) } else { None }).collect();
        assert_eq!(fired.len(), 3);
        for (k, s) in fired.iter().enumerate() {
            assert_eq!((s.found.window_start_us, s.found.steady_windows), ((k as u64 + 3) * 200_000, k as u16 + 3));
            assert_eq!((s.found.centre_hz, s.found.width_hz, s.found.first_seen_us), (876_950_000, 2_000_000, 0));
            assert_eq!((s.evidence.source, s.evidence.stage), (Source::SteadyEmitter, Stage::Detection));
            assert_eq!(s.evidence.provenance.sensor_id, 7);
            assert_eq!(s.evidence.provenance.rx_time_us, s.found.window_start_us);
            assert_eq!(s.evidence.provenance.time_uncertainty_us, 20 + 50, "the clock's, plus one frame");
            let e = s.evidence.emitter.unwrap();
            assert_eq!((e.rule.name, e.protocol, e.interval_us), ("steady-emitter", "unknown steady emitter", 0));
            assert_eq!((e.band_low_hz, e.band_high_hz), (875_950_000, 877_950_000));
            assert!(e.confidence_pct <= 50);
            assert!(!s.evidence.raises_threat_alert_alone() && !s.evidence.establishes_identity());
        }

        // each window's report counts what the steady path sent while it was open
        for (k, w) in wins.iter().enumerate() {
            assert_eq!((w.detections, w.occupied_spans, w.steady, w.lost), (1, 1, u16::from(k >= 3), 0), "window {k}");
        }
        // what stays on air is not a burst: the hopping path saw only the hopper's packets
        assert!(wins.iter().all(|w| w.groups == 1 && (48..=50).contains(&w.bursts)), "{wins:?}");
        assert!(wins[0].carriers >= 1, "the extractor counted it and passed nothing on: {:?}", wins[0]);

        // a span and the rule's firing on it come before the report of the window they ended in
        let order: Vec<u8> = events
            .iter()
            .skip_while(|e| !matches!(e, Event::Steady(_)))
            .take(3)
            .map(|e| match e {
                Event::Steady(_) => 0,
                Event::Detection(_) => 1,
                Event::Window(_) => 2,
                _ => 9,
            })
            .collect();
        assert_eq!(order, [0, 1, 2]);
    }

    #[test]
    fn an_emitter_that_switches_at_a_fixed_period_is_reported_with_its_period() {
        // 2 MHz in bins 80 to 99, on for 30 frames of every 50: a period of 2.5 ms
        let level = |f: u64, i: usize| if (80..100).contains(&i) && f % 50 < 30 { FLOOR + 200 } else { FLOOR };
        let mut ing = Ingest::<128, 256>::new(cfg_aligned()).unwrap();
        let events = feed(&mut ing, 0, 24_100, level);
        let fired: Vec<PeriodicDetection> = events.iter().filter_map(|e| if let Event::Periodic(p) = e { Some(*p) } else { None }).collect();
        assert_eq!(fired.len(), 3, "in the fourth, fifth and sixth window");
        for (k, p) in fired.iter().enumerate() {
            assert_eq!((p.found.window_start_us, p.found.periodic_windows), ((k as u64 + 3) * 200_000, k as u16 + 3));
            assert_eq!((p.found.period_us, p.found.duty_pct, p.found.starts), (2_500, 60, 80));
            assert_eq!((p.found.centre_hz, p.found.width_hz), (876_950_000, 2_000_000));
            assert_eq!((p.evidence.source, p.evidence.stage), (Source::PeriodicEmitter, Stage::Detection));
            assert_eq!(p.evidence.provenance.time_uncertainty_us, 20 + 50);
            let e = p.evidence.emitter.unwrap();
            assert_eq!((e.rule.name, e.protocol, e.interval_us), ("periodic-emitter", "unknown periodic emitter", 2_500));
            assert!(e.confidence_pct <= 40);
            assert!(!p.evidence.raises_threat_alert_alone() && !p.evidence.establishes_identity());
        }
        assert!(!events.iter().any(|e| matches!(e, Event::Steady(_) | Event::Detection(_))), "neither steady nor a hopper");
        for (k, w) in reports(&events).iter().enumerate() {
            assert_eq!((w.occupied_spans, w.steady, w.periodic, w.detections), (1, 0, u16::from(k >= 3), 0), "window {k}");
        }
    }

    /// Six windows of a scene, with the sorter taking trains on one frequency out
    /// first or sorting by timing alone: for each window, each hopper reported as
    /// (bursts, interval, lowest and highest burst in units of 100 kHz).
    fn hoppers_found(level: impl Fn(u64, usize) -> i16, trains_first: bool) -> Vec<Vec<(u16, u32, u64, u64)>> {
        let mut c = cfg_aligned();
        if !trains_first {
            c.sorter.same_freq_hz = 0;
        }
        let mut ing = Ingest::<128, 256>::new(c).unwrap();
        let events = feed(&mut ing, 0, 24_100, level);
        let mut windows = vec![Vec::new(); 6];
        for d in detections(&events) {
            assert_eq!(d.evidence.source, Source::UnknownHopper);
            windows[d.window.seq as usize].push((d.group.bursts, d.group.interval_us, d.group.low_hz / 100_000, d.group.high_hz / 100_000));
        }
        windows
    }

    #[test]
    fn an_emitter_that_keeps_a_period_does_not_cost_the_hopper_beside_it_its_detection() {
        // The hopper of these tests, 4 ms between packets on 868.2 to 873.7 MHz, and a
        // 2 MHz emitter that switches on and off, on for `on` frames of every `of`.
        let emitter = |f: u64, i: usize, bins: core::ops::Range<usize>, on: u64, of: u64| f >= 100 && bins.contains(&i) && f % of < on;
        let lit = |on: bool, f: u64, i: usize| if on { FLOOR + 200 } else { hopper(f, i) };
        // the hopper alone, as every scene should report it: one group a window, its own
        let alone = hoppers_found(hopper, true);
        assert_eq!(alone[1..], vec![vec![(50, 4_000, 8_682, 8_737)]; 5]);
        assert_eq!(alone[0], [(48, 4_000, 8_682, 8_737)]);

        // 1.5 ms of every 2.5 ms, above the hopper: every 20 ms the two start together
        let above = |f: u64, i: usize| lit(emitter(f, i, 80..100, 30, 50), f, i);
        assert_eq!(hoppers_found(above, true), alone);
        let by_timing = hoppers_found(above, false);
        assert!(by_timing.iter().all(|w| w.len() == 2 && w[0].1 == 2_500 && w[0].3 == 8_769), "the emitter as a hopper, with the hopper's bursts in it: {by_timing:?}");

        // 6 ms of every 10 ms: by timing alone one lattice of 2 ms held most of both
        let slower = |f: u64, i: usize| lit(emitter(f, i, 80..100, 120, 200), f, i);
        assert_eq!(hoppers_found(slower, true), alone);
        assert_eq!(hoppers_found(slower, false)[1..], vec![vec![(58, 2_000, 8_682, 8_769)]; 5]);

        // 0.8 ms of every 8 ms, in step with every second packet of the hopper: told
        // apart by the hopper's packet beside each of the emitter's bursts
        let in_step = |f: u64, i: usize| lit(emitter(f, i, 80..100, 16, 160), f, i);
        assert_eq!(hoppers_found(in_step, true), alone);
        assert_eq!(hoppers_found(in_step, false)[1..], vec![vec![(50, 4_000, 8_682, 8_769), (25, 8_000, 8_682, 8_737)]; 5]);

        // the first scene with the emitter below the hopper, where its burst comes first
        // in the list when the two start together (the hopper moved up 3.8 MHz)
        let below = |f: u64, i: usize| if emitter(f, i, 5..25, 30, 50) { FLOOR + 200 } else { hopper(f, i.wrapping_sub(38)) };
        let moved: Vec<Vec<(u16, u32, u64, u64)>> = alone.iter().map(|w| w.iter().map(|&(n, t, lo, hi)| (n, t, lo + 38, hi + 38)).collect()).collect();
        assert_eq!(hoppers_found(below, true), moved);
        assert!(hoppers_found(below, false).iter().all(|w| w.len() == 2));

        // What is not told apart: 0.8 ms of every 4 ms, exactly between the hopper's
        // packets. The two together are every slot of a lattice of 2 ms, as one emitter
        // that came back to the same channel with every second packet would be.
        let between = |f: u64, i: usize| if emitter(f + 40, i, 5..25, 16, 80) { FLOOR + 200 } else { hopper(f, i.wrapping_sub(38)) };
        for trains_first in [true, false] {
            assert_eq!(hoppers_found(between, trains_first)[1..], vec![vec![(100, 2_000, 8_694, 8_775)]; 5]);
        }
    }

    #[test]
    fn the_steady_path_can_be_left_out() {
        let mut ing = Ingest::<128, 256>::new(Config { steady: None, ..cfg() }).unwrap();
        let events = feed(&mut ing, 0, 24_100, hopper_and_steady);
        assert!(events.iter().all(|e| matches!(e, Event::Detection(_) | Event::Window(_))));
        let wins = reports(&events);
        assert_eq!(wins.len(), 6);
        assert!(wins.iter().all(|w| (w.detections, w.occupied_spans, w.steady, w.periodic) == (1, 0, 0, 0)));
    }

    #[test]
    fn the_steady_path_takes_its_geometry_from_the_spectrum() {
        // a steady setup written for another band and frame rate is corrected, not obeyed
        let other = steady_detector::Config { window_frames: 4_000, ..steady_detector::Config::new(2_400_000_000, 250_000, 16) };
        let mut ing = Ingest::<128, 256>::new(Config { steady: Some(other), ..cfg() }).unwrap();
        let events = feed(&mut ing, 0, 8_100, hopper_and_steady);
        let span = events.iter().find_map(|e| if let Event::Span(s) = e { Some(*s) } else { None }).unwrap();
        assert_eq!((span.centre_hz, span.width_hz), (876_950_000, 2_000_000));
    }

    #[test]
    fn more_occupied_spans_than_can_be_followed_are_counted_as_lost() {
        // ten emitters of 1.2 MHz, 2 MHz apart, in 256 bins: two more than the table holds
        let level = |_: u64, i: usize| if (20..220).contains(&i) && (i - 20) % 20 < 12 { FLOOR + 200 } else { FLOOR };
        let mut ing = Ingest::<256, 256>::new(cfg_aligned()).unwrap();
        let events = feed(&mut ing, 0, 8_100, level);
        let wins = reports(&events);
        assert_eq!(wins.len(), 2);
        for w in &wins {
            assert_eq!((w.occupied_spans as usize, w.lost), (STEADY_TRACKS + 2, 2), "every span is measured; two could not be followed: {w:?}");
        }
    }

    #[test]
    fn unusable_setups_and_wrong_frame_lengths_are_refused() {
        assert!(Ingest::<BINS, 0>::new(cfg()).is_none());
        assert!(Ingest::<BINS, 257>::new(cfg()).is_none());
        assert!(Ingest::<BINS, 256>::new(Config { window_us: 0, ..cfg() }).is_none());
        assert!(Ingest::<0, 256>::new(cfg()).is_none());
        // too few bins for the steady path: refused with it, accepted without it
        assert!(Ingest::<4, 256>::new(cfg()).is_none());
        assert!(Ingest::<4, 256>::new(Config { steady: None, ..cfg() }).is_some());
        let mut bad = cfg();
        bad.steady.as_mut().unwrap().min_windows = 0;
        assert!(Ingest::<BINS, 256>::new(bad).is_none(), "a steady setup the detector refuses");
        let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
        let mut n = 0;
        assert_eq!(ing.push_frame(0, &[0; 3], |_| n += 1), Err(FrameError::WrongLength));
        ing.finish(|_| n += 1);
        assert_eq!(n, 0);
    }

    /// A hundred packets of a link on the ExpressLRS 2.4 GHz plan, one every 4 ms, each
    /// 800 kHz wide; every eighth, thirteen in all, was measured together with a wide
    /// transmission: `merged_hz` wide and centred off the plan.
    fn link_under_a_wide_emitter(merged_hz: u32) -> (Vec<Burst>, Vec<u32>) {
        let dom = elrs_detector::DOMAINS.iter().find(|d| d.name == "ISM2G4").unwrap();
        (0..100u64)
            .map(|n| {
                let merged = n % 8 == 3;
                // between two channels of the plan
                let freq_hz = if merged { 2_440_900_000 } else { dom.channel_hz(elrs_detector::sim::hop_channel(0x00C0_FFEE, n / 4, dom.channels)) };
                (Burst { t_us: 1_000 + n * 4_000, freq_hz }, if merged { merged_hz } else { 800_000 })
            })
            .unzip()
    }

    fn classified(bursts: &[Burst], widths: &[u32], width_outlier: u8) -> (Classified, Vec<Source>) {
        let c = cfg();
        let rules = Rules { sorter: &c.sorter, elrs: &c.elrs, hopper: &c.hopper, width_outlier };
        let window = WindowRef { seq: 0, start_us: 0, length_us: 400_000 };
        let mut fired = Vec::new();
        let got = classify_window_wide(bursts, widths, window, &rules, |t| Provenance { sensor_id: 7, rx_time_us: t, time_uncertainty_us: 70 }, |d| fired.push(d.evidence.source));
        (got, fired)
    }

    #[test]
    fn a_burst_far_wider_than_its_groups_others_is_not_shown_to_the_rules() {
        let (bursts, widths) = link_under_a_wide_emitter(20_000_000);
        let said = |set_aside: u16, source: Source| (Classified { groups: 1, unassigned: 0, detections: 1, set_aside }, vec![source]);
        // thirteen in a hundred off the plan are more than the ExpressLRS rule allows
        assert_eq!(classified(&bursts, &[], DEFAULT_WIDTH_OUTLIER), said(0, Source::UnknownHopper));
        assert_eq!(classified(&bursts, &widths, 0), said(0, Source::UnknownHopper));
        // set aside, the rest is what the rule was written for
        assert_eq!(classified(&bursts, &widths, DEFAULT_WIDTH_OUTLIER), said(13, Source::ElrsSignature));
        // the call for bursts of no known width is the same as handing over no widths
        let c = cfg();
        let rules = Rules { sorter: &c.sorter, elrs: &c.elrs, hopper: &c.hopper, width_outlier: DEFAULT_WIDTH_OUTLIER };
        let window = WindowRef { seq: 0, start_us: 0, length_us: 400_000 };
        let plain = classify_window(&bursts, window, &rules, |t| Provenance { sensor_id: 7, rx_time_us: t, time_uncertainty_us: 70 }, |_| {});
        assert_eq!(plain, classified(&bursts, &[], DEFAULT_WIDTH_OUTLIER).0);

        // four times the middle width is still one of the group; a hertz more is not
        let (bursts, widths) = link_under_a_wide_emitter(3_200_000);
        assert_eq!(classified(&bursts, &widths, 4), said(0, Source::UnknownHopper));
        let (bursts, widths) = link_under_a_wide_emitter(3_200_001);
        assert_eq!(classified(&bursts, &widths, 4), said(13, Source::ElrsSignature));
        assert_eq!(classified(&bursts, &widths, 5), said(0, Source::UnknownHopper), "the factor is the setting");

        // a width that is not known sets nothing aside, for that burst
        let (bursts, mut widths) = link_under_a_wide_emitter(20_000_000);
        for w in widths.iter_mut().filter(|w| **w == 20_000_000).take(5) {
            *w = 0;
        }
        assert_eq!(classified(&bursts, &widths, 4).0.set_aside, 8);
        // widths for the first sixty bursts only: the rest are not known
        assert_eq!(classified(&bursts, &widths[..60], 4).0.set_aside, 3);
        // Known for forty of a hundred: the middle width is the middle of the forty, and
        // the sixty that are not known neither count toward it nor are set aside.
        let (bursts, mut widths) = link_under_a_wide_emitter(20_000_000);
        widths[40..].fill(0);
        // (eight off the plan among the ninety-five shown are fewer than one in ten)
        assert_eq!(classified(&bursts, &widths, 4), said(5, Source::ElrsSignature));
    }

    #[test]
    fn the_measure_is_the_groups_own_and_at_least_half_of_a_group_is_shown() {
        // a link whose every packet is 20 MHz wide keeps them all
        let (bursts, _) = link_under_a_wide_emitter(20_000_000);
        assert_eq!(classified(&bursts, &[20_000_000; 100], 4).0.set_aside, 0);
        // Half narrow and half wide: the middle one is narrow, and the wide half goes.
        let half: Vec<u32> = (0..100).map(|n| if n % 2 == 0 { 800_000 } else { 20_000_000 }).collect();
        assert_eq!(classified(&bursts, &half, 4).0.set_aside, 50);
        // One more wide than narrow: the middle one is wide, and none goes.
        let more: Vec<u32> = (0..100).map(|n| if n % 2 == 0 && n != 0 { 800_000 } else { 20_000_000 }).collect();
        assert_eq!(classified(&bursts, &more, 4).0.set_aside, 0);
        // nothing in no group, and no group, is no trouble
        assert_eq!(classified(&[], &[], 4), (Classified { groups: 0, unassigned: 0, detections: 0, set_aside: 0 }, vec![]));
    }

    #[test]
    fn each_window_reports_what_was_passed_over_in_it_and_not_before() {
        let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
        // two frames are too few for a burst, and 80 ms are too many
        let short = [200u64, 4_200, 4_300];
        let long = [300u64, 4_400, 6_100];
        let level = |f: u64, i: usize| {
            let on = short.iter().any(|s| (*s..s + 2).contains(&f)) && (10..=13).contains(&i) || long.iter().any(|s| (*s..s + 1_600).contains(&f)) && (40..=43).contains(&i);
            if on { FLOOR + 200 } else { FLOOR }
        };
        let events = feed(&mut ing, 0, 12_001, level);
        assert_eq!(reports(&events).iter().map(|w| (w.too_short, w.carriers, w.lost)).collect::<Vec<_>>(), [(1, 1, 0), (2, 2, 0), (0, 0, 0)]);
    }

    #[test]
    fn a_floor_at_either_end_of_its_range_is_inside_it() {
        let degraded = |range| {
            let mut ing = Ingest::<BINS, 256>::new(Config { floor_range_db10: Some(range), degraded_after_us: 0, ..cfg() }).unwrap();
            feed(&mut ing, 0, 8_000, |_, _| FLOOR).iter().any(|e| matches!(e, Event::ReceptionDegraded(_)))
        };
        assert_eq!([(300, 300), (301, 400), (200, 299)].map(degraded), [false, true, true]);
    }

    #[test]
    fn the_frames_passed_over_are_counted_and_belong_to_their_windows() {
        const WIDE: usize = burst_extract::BAND_RISE_BINS;
        let spectrum = burst_extract::Config { band_rise_db10: burst_extract::BAND_RISE_DB10, ..burst_extract::Config::new(868_000_000, 100_000, FRAME_US as u32) };
        let cfg = Config { window_us: 200_000, ..Config::new(spectrum, 7, 20) };
        let per_window = 200_000 / FRAME_US;
        let mut ing = Ingest::<WIDE, 64>::new(cfg).unwrap();
        let mut said = vec![];
        let mut passed = vec![];
        for f in 0..3 * per_window {
            // three frames of the first window, none of the second, two of the third
            let risen = (100..103).contains(&f) || (2 * per_window..2 * per_window + 2).contains(&f);
            ing.push_frame(f * FRAME_US, &[if risen { 360 } else { 300 }; WIDE], |e| said.push(e)).unwrap();
            if f % per_window == per_window - 1 {
                passed.push(ing.passed_over());
            }
        }
        ing.finish(|e| said.push(e));
        assert_eq!(passed, [3, 3, 5]);
        assert_eq!(reports(&said).iter().map(|w| w.frames as u64).collect::<Vec<_>>(), [per_window; 3]);
    }
}
