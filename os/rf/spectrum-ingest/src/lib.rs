// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # spectrum-ingest
//!
//! The Layer-3 crates as one pipeline, the way `rid-ingest` is for Layer 1. A caller
//! hands it power spectra one frame at a time and gets back three kinds of event:
//!
//! ```text
//! spectra → burst-extract → window of bursts → burst-sorter → detectors → events
//! ```
//!
//! | Event | What it states | Stage in the RF evidence schema |
//! |---|---|---|
//! | [`Event::Window`] | What was measured in one window of time: mean level, noise floor, how many bursts, how many were lost | Observation (a band aggregate) |
//! | [`Event::Detection`] | A rule fired on that window's bursts, with the rule, its confidence and the window it fired on | Detection |
//! | [`Event::ReceptionDegraded`] / [`Event::ReceptionRestored`] | The band's noise floor left, or returned to, the range it was calibrated for | The fact behind the schema's operational condition OP-12 |
//!
//! Time is cut into windows that do not overlap. When a window ends, its bursts are
//! sorted into per-emitter groups, each group is offered to the detectors, and the window
//! is reported. A window also ends early when its burst list is full.
//!
//! ## What it does not do
//!
//! - **It raises no alert and writes no record.** Those belong to the kernel's rule path.
//!   This crate produces values for that path to judge.
//! - **It does not follow an emitter from one window to the next.** An emitter that
//!   stays on air fires once per window. Deciding that two firings are the same activity
//!   is a correlator's work (the schema's Hypothesis stage), and a measured signal
//!   signature must never be used as a key for a device.
//! - **A reception event says the floor is outside its range and nothing else** — not
//!   why, and not who. The schema fixes the wording as "reception degraded in band X".
//! - The noise floor follows a sudden rise only after a delay (the extractor first treats
//!   the rise as a signal), so a reception event lags the change by a window or more.
//! - **Tested on synthetic spectra only**, like the crates underneath it.
//!
//! `no_std`, no heap, integer arithmetic only.

pub use burst_extract::{Burst, FrameError};
use burst_extract::{Extractor, Stats, Window, WARMUP_FRAMES};
pub use burst_sorter::Group;
pub use rf_evidence::RfEvidence;
use rf_evidence::Provenance;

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
    /// An ExpressLRS seed to confirm, if one is known.
    pub elrs_seed: Option<u32>,
    pub sorter: burst_sorter::Config,
    pub elrs: elrs_detector::Config,
    pub hopper: hop_detector::Config,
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
            elrs_seed: None,
            sorter: burst_sorter::Config::default(),
            elrs: elrs_detector::Config::default(),
            hopper: hop_detector::Config::default(),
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
    /// Bursts lost because a fixed-size table was full.
    pub lost: u32,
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
    /// A window ended.
    Window(WindowReport),
    /// The noise floor has been outside its calibrated range for the configured time.
    ReceptionDegraded(Reception),
    /// It is back inside the range.
    ReceptionRestored(Reception),
}

/// The pipeline, over spectra of `N` bins and windows of at most `M` bursts.
pub struct Ingest<const N: usize, const M: usize> {
    cfg: Config,
    extractor: Extractor<N>,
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
    /// `None` if the spectrum geometry is unusable, the window length is zero, or `M`
    /// is zero or more than the sorter examines ([`burst_sorter::MAX_BURSTS`]).
    pub fn new(cfg: Config) -> Option<Self> {
        if M == 0 || M > burst_sorter::MAX_BURSTS || cfg.window_us == 0 {
            return None;
        }
        Some(Ingest {
            cfg,
            extractor: Extractor::new(cfg.spectrum)?,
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
        self.extractor.push(t_us, bins, |e| window.push(e.burst()))?;
        self.frames += 1;
        self.level_sum += bins.iter().map(|&b| b as i64).sum::<i64>();
        self.last_frame_us = t_us;

        if self.window.is_full() {
            self.close(t_us + self.cfg.spectrum.frame_us as u64, &mut sink);
        }
        Ok(())
    }

    /// End the capture: close every open burst and report the window in progress.
    pub fn finish(&mut self, mut sink: impl FnMut(Event)) {
        let window = &mut self.window;
        self.extractor.flush(|e| window.push(e.burst()));
        if self.window_start.is_some() && self.frames > 0 {
            self.close(self.last_frame_us + self.cfg.spectrum.frame_us as u64, &mut sink);
        }
    }

    /// End the window in progress at `end_us`: detect, report, and start afresh.
    fn close(&mut self, end_us: u64, sink: &mut impl FnMut(Event)) {
        let Some(start_us) = self.window_start.take() else { return };
        let wref = WindowRef { seq: self.seq, start_us, length_us: core::cmp::min(end_us - start_us, u32::MAX as u64) as u32 };
        self.seq = self.seq.wrapping_add(1);

        // bursts → per-emitter groups → detectors
        let bursts = self.window.as_slice();
        let sorted = burst_sorter::sort(bursts, &self.cfg.sorter);
        let mut scratch = [Burst { t_us: 0, freq_hz: 0 }; burst_sorter::MAX_BURSTS];
        let mut detections = 0u8;
        for (g, group) in sorted.groups().iter().enumerate() {
            let n = sorted.copy_group(bursts, g as u8, &mut scratch);
            let Some(found) = hop_detector::classify(&scratch[..n], self.cfg.elrs_seed, &self.cfg.elrs, &self.cfg.hopper) else { continue };
            let provenance = Provenance {
                sensor_id: self.cfg.sensor_id,
                rx_time_us: scratch[0].t_us,
                time_uncertainty_us: self.cfg.clock_uncertainty_us.saturating_add(self.cfg.spectrum.frame_us),
            };
            detections += 1;
            sink(Event::Detection(Detection { window: wref, group: *group, evidence: rf_evidence::from_classification(&found, provenance) }));
        }

        // what was measured
        let now = self.extractor.stats();
        let then = self.stats_at_open;
        let floor = self.extractor.floor_mean_db10();
        let readings = self.frames as i64 * N as i64;
        sink(Event::Window(WindowReport {
            window: wref,
            frames: self.frames,
            mean_level_db10: self.level_sum.checked_div(readings).unwrap_or(0) as i16,
            floor_db10: floor,
            bursts: bursts.len() as u16,
            groups: sorted.groups().len() as u8,
            unassigned: sorted.unassigned() as u16,
            detections,
            too_short: now.too_short - then.too_short,
            carriers: now.carriers - then.carriers,
            lost: (now.dropped - then.dropped) + (self.window.dropped() - self.window_dropped_at_open),
        }));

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
            if !self.degraded_reported && end_us - since >= self.cfg.degraded_after_us as u64 {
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
    fn feed<const M: usize>(ing: &mut Ingest<BINS, M>, from: u64, frames: u64, level: impl Fn(u64, usize) -> i16) -> Vec<Event> {
        let mut out = Vec::new();
        for f in from..from + frames {
            let mut bins = [0i16; BINS];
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

    #[test]
    fn unusable_setups_and_wrong_frame_lengths_are_refused() {
        assert!(Ingest::<BINS, 0>::new(cfg()).is_none());
        assert!(Ingest::<BINS, 257>::new(cfg()).is_none());
        assert!(Ingest::<BINS, 256>::new(Config { window_us: 0, ..cfg() }).is_none());
        assert!(Ingest::<0, 256>::new(cfg()).is_none());
        let mut ing = Ingest::<BINS, 256>::new(cfg()).unwrap();
        let mut n = 0;
        assert_eq!(ing.push_frame(0, &[0; 3], |_| n += 1), Err(FrameError::WrongLength));
        ing.finish(|_| n += 1);
        assert_eq!(n, 0);
    }
}
