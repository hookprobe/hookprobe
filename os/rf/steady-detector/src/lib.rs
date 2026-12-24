// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # steady-detector
//!
//! Finds emitters that **stay on air on one frequency**: the case the hopping detectors
//! do not see. A control link hops and sends short packets; a video downlink sits on one
//! channel, several megahertz wide, and transmits all the time or nearly so.
//! `burst-extract` drops anything longer than a packet and only counts it.
//!
//! ```text
//! power spectra ──► mean level per bin, per window ──► occupied spans ──► followed across windows
//!                   time on air of each followed span, per frame      ──► rule: steady for N windows
//! ```
//!
//! It measures that something is on air, where in the band, how wide and for what share
//! of the time. It demodulates nothing and never looks at what a transmission carries.
//!
//! Per window (400 ms unless set otherwise):
//!
//! 1. **Floor.** The lower quartile of the bins' mean levels.
//! 2. **Spans.** Runs of bins whose mean is above the floor by a margin, short gaps
//!    bridged. Each is reported as a measurement, steady or not: centre, width, level.
//! 3. **Time on air.** A span seen in the window before is watched frame by frame: a
//!    frame counts as on air if *any* of the span's bins is well above the floor. That
//!    holds for a signal whose energy moves about inside its channel from frame to
//!    frame, as a frequency-modulated one does, and it is the share of frames, so a
//!    signal that comes in packets scores its share of air time.
//! 4. **Rule.** A span that is on air for at least 90 % of the frames, window after
//!    window, is a steady emitter.
//!
//! ## The rule
//!
//! [`RULE_NAME`] version [`RULE_VERSION`], highest confidence [`MAX_CONFIDENCE`].
//! Deterministic, integer arithmetic only.
//!
//! **It says "an emitter stays on air here", nothing more.** It does not say what the
//! emitter is. Declared false positives: every transmitter that sends continuously or
//! nearly so in the band watched — a broadcast, a wireless camera or video sender, a
//! point-to-point radio link, a Wi-Fi network under saturating load, a radar that does
//! not pause — and receiver artefacts wide enough to pass the width limits. A steady
//! emitter is not a drone, and this rule alone must never raise an alert.
//!
//! A [`Plan`] is a list of channel centres supplied by the caller. If a steady emitter
//! sits on one, the detection names the plan and the channel; that is a label, and it
//! raises no confidence. **No plan is built in.** The published channel tables for
//! analog video on 5.8 GHz were found only in GPL-licensed projects; frequencies are
//! facts, but the choice to copy such a table in is left to the owner.
//!
//! ## Limits
//!
//! - Tested on synthetic spectra and synthetic samples only. No recording of a real
//!   video link, analog or digital, has been used, and no detection or false-alarm rate
//!   is claimed. Every threshold is a starting value chosen here.
//! - The floor is one number for the whole band. A receiver whose pass band is not flat
//!   within the margin shows a span where there is none; if more than three quarters of
//!   the band is occupied, the floor is wrong.
//! - A span cut by the edge of the band is reported but never ruled on: its width is
//!   not known.
//! - An emitter needs four windows to fire: one to be seen, three to be measured.
//! - A receiver that steps its gain restarts the count (the floor moved).
//! - Two emitters whose spans touch are one span.
//!
//! `no_std`, no heap, no floating point.

/// Name of the rule, carried on every detection.
pub const RULE_NAME: &str = "steady-emitter";
/// Version of the rule.
pub const RULE_VERSION: u16 = 1;
/// The highest confidence this rule may state, 0 to 100.
pub const MAX_CONFIDENCE: u8 = 50;

/// Fewest bins in a frame.
pub const MIN_BINS: usize = 8;
/// Most bins in a frame.
pub const MAX_BINS: usize = 4096;
/// Fewest frames in a window.
pub const MIN_WINDOW_FRAMES: u32 = 16;
/// Most frames in a window: the sum of a bin's levels must fit 32 bits.
pub const MAX_WINDOW_FRAMES: u32 = 60_000;

/// How sure the rule is that the emitter is steady. Not a statement about what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    /// Steady for [`Config::min_windows`] windows.
    Low,
    /// Steady for [`Config::medium_windows`] windows.
    Medium,
}

impl Confidence {
    /// 0 to 100, never above [`MAX_CONFIDENCE`].
    pub const fn pct(self) -> u8 {
        match self {
            Confidence::Low => 30,
            Confidence::Medium => MAX_CONFIDENCE,
        }
    }
}

/// A list of channel centres a steady emitter may be labelled with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    pub name: &'static str,
    pub channels_hz: &'static [u64],
    /// Narrowest and widest emission this plan's channels carry, Hz.
    pub min_width_hz: u32,
    pub max_width_hz: u32,
}

/// Geometry of the spectra and the thresholds. Every threshold is a value chosen here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Centre frequency of bin 0, Hz, as `burst-extract` and `iq-spectrum` give it. The
    /// band starts half a bin below.
    pub first_bin_hz: u64,
    /// Spacing between bin centres, Hz.
    pub bin_hz: u32,
    /// Time from one frame to the next, microseconds. Reported, not used for limits.
    pub frame_us: u32,
    /// Frames per window.
    pub window_frames: u32,
    /// How far a bin's mean must be above the floor to be occupied, tenths of a decibel.
    pub mean_threshold_db10: i16,
    /// How far any one bin of a span must be above the floor for the frame to count as
    /// on air, tenths of a decibel. High, so that noise alone rarely reaches it.
    pub peak_threshold_db10: i16,
    /// Gaps up to this wide inside a span are bridged, Hz.
    pub merge_hz: u32,
    /// Spans narrower than this are ignored, Hz.
    pub min_width_hz: u32,
    /// Spans wider than this are reported but not ruled on, Hz.
    pub max_width_hz: u32,
    /// Share of frames on air for a window to count as steady, percent.
    pub min_duty_pct: u8,
    /// Steady windows in a row before the rule fires.
    pub min_windows: u16,
    /// Steady windows in a row for [`Confidence::Medium`].
    pub medium_windows: u16,
    /// A span is the same one as in the window before if its centre moved by no more
    /// than this, Hz,
    pub centre_tolerance_hz: u32,
    /// and its width changed by no more than this, Hz.
    pub width_tolerance_hz: u32,
    /// A floor that moves by more than this between windows makes the time on air of
    /// that window unknown, tenths of a decibel.
    pub floor_step_db10: i16,
    /// Channel plans to label a steady emitter with. May be empty.
    pub plans: &'static [Plan],
    /// How far from a plan's channel centre an emitter's centre may be, Hz.
    pub plan_tolerance_hz: u32,
}

impl Config {
    /// The defaults for spectra of this geometry, with windows of about 400 ms.
    pub const fn new(first_bin_hz: u64, bin_hz: u32, frame_us: u32) -> Self {
        // a frame period of zero is refused by `Detector::new`
        let window_frames = match 400_000u32.checked_div(frame_us) {
            None => 0,
            Some(f) if f < MIN_WINDOW_FRAMES => MIN_WINDOW_FRAMES,
            Some(f) if f > MAX_WINDOW_FRAMES => MAX_WINDOW_FRAMES,
            Some(f) => f,
        };
        Config {
            first_bin_hz,
            bin_hz,
            frame_us,
            window_frames,
            mean_threshold_db10: 40,
            peak_threshold_db10: 130,
            merge_hz: 300_000,
            min_width_hz: 1_000_000,
            max_width_hz: 40_000_000,
            min_duty_pct: 90,
            min_windows: 3,
            medium_windows: 10,
            centre_tolerance_hz: 500_000,
            width_tolerance_hz: 1_000_000,
            floor_step_db10: 30,
            plans: &[],
            plan_tolerance_hz: 1_000_000,
        }
    }
}

/// Why a [`Config`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    /// The number of bins is outside [`MIN_BINS`] to [`MAX_BINS`].
    Bins,
    /// The bin width or the frame period is zero.
    Geometry,
    /// The window length is outside [`MIN_WINDOW_FRAMES`] to [`MAX_WINDOW_FRAMES`].
    Window,
    /// A threshold is negative, a percentage is above 100, the widths are out of order,
    /// or the window counts are zero or out of order.
    Threshold,
}

/// A frame that could not be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The frame does not have the detector's number of bins.
    WrongLength,
}

/// One occupied span in one window: a measurement, steady or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// Time of the window's first frame, microseconds.
    pub window_start_us: u64,
    pub centre_hz: u64,
    pub width_hz: u32,
    /// Mean level of its bins above the floor, tenths of a decibel.
    pub level_db10: i16,
    /// Share of this window's frames in which it was on air, percent. `None` in the
    /// first window a span is seen (it was not yet watched), when the floor moved, and
    /// when no room was left to follow it.
    pub duty_pct: Option<u8>,
    /// It touches the edge of the band, so its real width and centre are not known.
    pub clipped: bool,
    /// Windows in a row it has been seen in, this one included.
    pub windows: u16,
}

/// Which channel of which plan an emitter sits on. A label only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanMatch {
    pub plan: &'static str,
    /// Index into [`Plan::channels_hz`].
    pub channel: u8,
}

/// The rule fired: an emitter has stayed on air here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Steady {
    /// Time of the first frame of the window it fired on, microseconds.
    pub window_start_us: u64,
    /// Time of the first frame of the window it was first seen in.
    pub first_seen_us: u64,
    pub centre_hz: u64,
    pub width_hz: u32,
    pub level_db10: i16,
    /// Share of this window's frames in which it was on air, percent.
    pub duty_pct: u8,
    /// Steady windows in a row, this one included.
    pub steady_windows: u16,
    pub confidence: Confidence,
    /// The first plan channel it sits on, if any.
    pub plan: Option<PlanMatch>,
}

/// What one window came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowReport {
    pub start_us: u64,
    pub frames: u32,
    /// The floor of this window, tenths of a decibel.
    pub floor_db10: i16,
    /// The floor moved by more than [`Config::floor_step_db10`] since the window before.
    pub floor_moved: bool,
    /// Spans reported in this window.
    pub spans: u16,
    /// Times the rule fired in this window.
    pub detections: u16,
    /// Spans that could not be followed because the table was full.
    pub lost: u16,
}

/// What the detector hands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Span(Span),
    Detection(Steady),
    Window(WindowReport),
}

#[derive(Debug, Clone, Copy)]
struct Track {
    active: bool,
    seen: bool,
    /// It existed before the current window began, so it was watched for all of it.
    watched: bool,
    first_bin: u16,
    last_bin: u16,
    centre_hz: u64,
    width_hz: u32,
    first_seen_us: u64,
    windows: u16,
    steady_windows: u16,
    on_frames: u32,
}

impl Track {
    const EMPTY: Track = Track {
        active: false,
        seen: false,
        watched: false,
        first_bin: 0,
        last_bin: 0,
        centre_hz: 0,
        width_hz: 0,
        first_seen_us: 0,
        windows: 0,
        steady_windows: 0,
        on_frames: 0,
    };
}

/// The detector for frames of `N` bins, following up to `M` spans at once.
#[derive(Debug, Clone)]
pub struct Detector<const N: usize, const M: usize> {
    cfg: Config,
    sum: [i32; N],
    mean: [i16; N],
    sorted: [i16; N],
    tracks: [Track; M],
    frames: u32,
    start_us: u64,
    /// The floor of the window before, once there has been one.
    floor: Option<i16>,
    windows: u64,
}

impl<const N: usize, const M: usize> Detector<N, M> {
    pub fn new(cfg: Config) -> Result<Self, ConfigError> {
        if !(MIN_BINS..=MAX_BINS).contains(&N) {
            return Err(ConfigError::Bins);
        }
        if cfg.bin_hz == 0 || cfg.frame_us == 0 {
            return Err(ConfigError::Geometry);
        }
        if !(MIN_WINDOW_FRAMES..=MAX_WINDOW_FRAMES).contains(&cfg.window_frames) {
            return Err(ConfigError::Window);
        }
        if cfg.mean_threshold_db10 < 0
            || cfg.peak_threshold_db10 < 0
            || cfg.floor_step_db10 < 0
            || cfg.min_duty_pct > 100
            || cfg.min_width_hz > cfg.max_width_hz
            || cfg.min_windows == 0
            || cfg.medium_windows < cfg.min_windows
        {
            return Err(ConfigError::Threshold);
        }
        Ok(Detector { cfg, sum: [0; N], mean: [0; N], sorted: [0; N], tracks: [Track::EMPTY; M], frames: 0, start_us: 0, floor: None, windows: 0 })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Windows completed.
    pub fn windows(&self) -> u64 {
        self.windows
    }

    /// Frames taken in since the last window ended. A window that never fills is never
    /// reported.
    pub fn pending_frames(&self) -> u32 {
        self.frames
    }

    /// Spans being followed.
    pub fn following(&self) -> usize {
        self.tracks.iter().filter(|t| t.active).count()
    }

    /// Feed one frame of `N` levels in tenths of a decibel, lowest frequency first, with
    /// the time of the frame. `sink` is called when the frame completes a window: once
    /// per span, once per firing of the rule, and last with the window's report.
    pub fn push_frame(&mut self, t_us: u64, bins: &[i16], sink: impl FnMut(Event)) -> Result<(), FrameError> {
        if bins.len() != N {
            return Err(FrameError::WrongLength);
        }
        if self.frames == 0 {
            self.start_us = t_us;
        }
        for (s, &b) in self.sum.iter_mut().zip(bins) {
            *s += b as i32;
        }
        if let Some(floor) = self.floor {
            let limit = floor as i32 + self.cfg.peak_threshold_db10 as i32;
            for t in self.tracks.iter_mut().filter(|t| t.active) {
                if bins[t.first_bin as usize..=t.last_bin as usize].iter().any(|&b| b as i32 >= limit) {
                    t.on_frames += 1;
                }
            }
        }
        self.frames += 1;
        if self.frames == self.cfg.window_frames {
            self.close(sink);
        }
        Ok(())
    }

    fn plan_of(&self, centre_hz: u64, width_hz: u32) -> Option<PlanMatch> {
        for plan in self.cfg.plans {
            if width_hz < plan.min_width_hz || width_hz > plan.max_width_hz {
                continue;
            }
            for (k, &ch) in plan.channels_hz.iter().enumerate().take(256) {
                if centre_hz.abs_diff(ch) <= self.cfg.plan_tolerance_hz as u64 {
                    return Some(PlanMatch { plan: plan.name, channel: k as u8 });
                }
            }
        }
        None
    }

    /// End the window: find the spans, match them to the ones followed, apply the rule.
    fn close(&mut self, mut sink: impl FnMut(Event)) {
        let frames = self.frames;
        for (m, &s) in self.mean.iter_mut().zip(&self.sum) {
            *m = (s / frames as i32) as i16;
        }
        self.sorted = self.mean;
        self.sorted.sort_unstable();
        let floor = self.sorted[N / 4];
        let floor_moved = self.floor.is_some_and(|prev| (floor as i32 - prev as i32).abs() > self.cfg.floor_step_db10 as i32);
        let measured = self.floor.is_some() && !floor_moved;
        let occupied_from = floor as i32 + self.cfg.mean_threshold_db10 as i32;
        let merge_bins = (self.cfg.merge_hz / self.cfg.bin_hz) as usize;

        for t in self.tracks.iter_mut() {
            t.seen = false;
        }
        let (mut spans, mut detections, mut lost) = (0u16, 0u16, 0u16);
        let mut i = 0usize;
        while i < N {
            if (self.mean[i] as i32) < occupied_from {
                i += 1;
                continue;
            }
            // a run of occupied bins, bridging gaps of up to `merge_bins`
            let first = i;
            let mut last = i;
            let mut j = i + 1;
            while j < N && j - last <= merge_bins + 1 {
                if self.mean[j] as i32 >= occupied_from {
                    last = j;
                }
                j += 1;
            }
            i = last + 1;

            let bins = (last - first + 1) as u64;
            let width = bins * self.cfg.bin_hz as u64;
            if width < self.cfg.min_width_hz as u64 {
                continue;
            }
            let width_hz = core::cmp::min(width, u32::MAX as u64) as u32;
            // bin `first` starts half a bin below its centre
            let centre_hz = (self.cfg.first_bin_hz + first as u64 * self.cfg.bin_hz as u64 + width / 2).saturating_sub(self.cfg.bin_hz as u64 / 2);
            let level_sum: i64 = self.mean[first..=last].iter().map(|&m| m as i64).sum();
            let level_db10 = (level_sum / bins as i64 - floor as i64) as i16;
            let clipped = first == 0 || last == N - 1;

            // the followed span nearest in centre that this could be
            let mut best: Option<usize> = None;
            for (k, t) in self.tracks.iter().enumerate() {
                if !t.active || t.seen {
                    continue;
                }
                let d = t.centre_hz.abs_diff(centre_hz);
                if d > self.cfg.centre_tolerance_hz as u64 || t.width_hz.abs_diff(width_hz) > self.cfg.width_tolerance_hz {
                    continue;
                }
                if best.is_none_or(|b| d < self.tracks[b].centre_hz.abs_diff(centre_hz)) {
                    best = Some(k);
                }
            }

            let mut span = Span { window_start_us: self.start_us, centre_hz, width_hz, level_db10, duty_pct: None, clipped, windows: 1 };
            match best {
                Some(k) => {
                    let plan = self.plan_of(centre_hz, width_hz);
                    let t = &mut self.tracks[k];
                    let duty = if t.watched && measured { Some((t.on_frames as u64 * 100 / frames as u64) as u8) } else { None };
                    let steady = !clipped && duty.is_some_and(|d| d >= self.cfg.min_duty_pct);
                    t.steady_windows = if steady { t.steady_windows.saturating_add(1) } else { 0 };
                    t.windows = t.windows.saturating_add(1);
                    t.seen = true;
                    t.first_bin = first as u16;
                    t.last_bin = last as u16;
                    t.centre_hz = centre_hz;
                    t.width_hz = width_hz;
                    span.duty_pct = duty;
                    span.windows = t.windows;
                    spans += 1;
                    sink(Event::Span(span));
                    if t.steady_windows >= self.cfg.min_windows && width_hz <= self.cfg.max_width_hz {
                        let confidence = if t.steady_windows >= self.cfg.medium_windows { Confidence::Medium } else { Confidence::Low };
                        detections += 1;
                        sink(Event::Detection(Steady {
                            window_start_us: self.start_us,
                            first_seen_us: t.first_seen_us,
                            centre_hz,
                            width_hz,
                            level_db10,
                            duty_pct: duty.unwrap_or(0),
                            steady_windows: t.steady_windows,
                            confidence,
                            plan,
                        }));
                    }
                }
                None => {
                    match self.tracks.iter_mut().find(|t| !t.active) {
                        Some(t) => {
                            *t = Track {
                                active: true,
                                seen: true,
                                watched: false,
                                first_bin: first as u16,
                                last_bin: last as u16,
                                centre_hz,
                                width_hz,
                                first_seen_us: self.start_us,
                                windows: 1,
                                steady_windows: 0,
                                on_frames: 0,
                            };
                        }
                        None => lost += 1,
                    }
                    spans += 1;
                    sink(Event::Span(span));
                }
            }
        }

        for t in self.tracks.iter_mut() {
            if t.active && !t.seen {
                t.active = false;
            }
            t.on_frames = 0;
            t.watched = t.active;
        }
        sink(Event::Window(WindowReport { start_us: self.start_us, frames, floor_db10: floor, floor_moved, spans, detections, lost }));
        self.floor = Some(floor);
        self.sum = [0; N];
        self.frames = 0;
        self.windows += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    const BINS: usize = 256;
    const BIN_HZ: u32 = 62_500;
    /// Centre of bin 0: the band starts at 5792 MHz.
    const FIRST_HZ: u64 = 5_792_000_000 + BIN_HZ as u64 / 2;
    const WINDOW: u32 = 500;
    /// Mean noise power per bin: 50 dB on the arbitrary scale.
    const NOISE: f64 = 1e5;

    struct Rng(u64);
    impl Rng {
        fn unit(&mut self) -> f64 {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            ((self.0 >> 11) as f64 + 1.0) / (1u64 << 53) as f64
        }
        fn gauss_pair(&mut self) -> (f64, f64) {
            let r = (-2.0 * self.unit().ln()).sqrt();
            let a = 2.0 * PI * self.unit();
            (r * a.cos(), r * a.sin())
        }
    }

    #[derive(Clone, Copy)]
    enum Kind {
        /// In every bin of the span, every frame.
        Flat,
        /// In `lit` bins of the span at a time, moving on every frame.
        Moving { lit: usize },
        /// Flat, but on for `on` frames out of every `period`.
        Packets { on: u64, period: u64 },
    }

    #[derive(Clone, Copy)]
    struct Signal {
        first: usize,
        last: usize,
        snr_db: f64,
        kind: Kind,
        /// Frames it is on air for: from, to (exclusive).
        from: u64,
        to: u64,
    }

    fn signal(first: usize, last: usize, snr_db: f64, kind: Kind) -> Signal {
        Signal { first, last, snr_db, kind, from: 0, to: u64::MAX }
    }

    /// One frame: complex Gaussian noise in every bin, plus the signals' amplitudes.
    fn frame(rng: &mut Rng, n: u64, signals: &[Signal], gain_db: f64) -> [i16; BINS] {
        let mut out = [0i16; BINS];
        for (bin, o) in out.iter_mut().enumerate() {
            let mut amp = 0.0;
            for s in signals {
                if bin < s.first || bin > s.last || n < s.from || n >= s.to {
                    continue;
                }
                let span = s.last - s.first + 1;
                let lit = match s.kind {
                    Kind::Flat => true,
                    Kind::Moving { lit } => (bin - s.first + span - (n as usize * lit) % span) % span < lit,
                    Kind::Packets { on, period } => n % period < on,
                };
                if lit {
                    amp += 10f64.powf(s.snr_db / 20.0);
                }
            }
            let (g1, g2) = rng.gauss_pair();
            let power = NOISE * 10f64.powf(gain_db / 10.0) * ((amp + g1 * 0.5f64.sqrt()).powi(2) + (g2 * 0.5f64.sqrt()).powi(2));
            *o = (100.0 * power.log10()).round() as i16;
        }
        out
    }

    fn config() -> Config {
        Config { window_frames: WINDOW, ..Config::new(FIRST_HZ, BIN_HZ, 16) }
    }

    /// Run `windows` windows and collect the events, grouped by window.
    fn run_with<const M: usize>(cfg: Config, seed: u64, windows: u64, signals: &[Signal], gain_db: impl Fn(u64) -> f64) -> Vec<Vec<Event>> {
        let mut det = Detector::<BINS, M>::new(cfg).unwrap();
        let mut rng = Rng(seed);
        let mut out = vec![Vec::new()];
        for n in 0..windows * cfg.window_frames as u64 {
            let f = frame(&mut rng, n, signals, gain_db(n / cfg.window_frames as u64));
            det.push_frame(n * 16, &f, |e| {
                let end = matches!(e, Event::Window(_));
                out.last_mut().unwrap().push(e);
                if end {
                    out.push(Vec::new());
                }
            })
            .unwrap();
        }
        assert!(out.pop().unwrap().is_empty());
        assert_eq!((out.len() as u64, det.windows(), det.pending_frames()), (windows, windows, 0));
        out
    }

    fn run(seed: u64, windows: u64, signals: &[Signal]) -> Vec<Vec<Event>> {
        run_with::<4>(config(), seed, windows, signals, |_| 0.0)
    }

    fn spans(w: &[Event]) -> Vec<Span> {
        w.iter().filter_map(|e| if let Event::Span(s) = e { Some(*s) } else { None }).collect()
    }

    fn detections(w: &[Event]) -> Vec<Steady> {
        w.iter().filter_map(|e| if let Event::Detection(d) = e { Some(*d) } else { None }).collect()
    }

    fn report(w: &[Event]) -> WindowReport {
        match w.last() {
            Some(Event::Window(r)) => *r,
            other => panic!("a window ends with its report: {other:?}"),
        }
    }

    /// 6 MHz, bins 96 to 191: 5798 to 5804 MHz.
    const WIDE: (usize, usize) = (96, 191);
    const WIDE_CENTRE: u64 = 5_801_000_000;

    #[test]
    fn noise_alone_gives_no_span() {
        let out = run(1, 20, &[]);
        for (k, w) in out.iter().enumerate() {
            let r = report(w);
            assert_eq!(w.len(), 1, "window {k}: {w:?}");
            assert_eq!((r.frames, r.spans, r.detections, r.lost, r.floor_moved), (WINDOW, 0, 0, 0, false));
            assert_eq!(r.start_us, k as u64 * WINDOW as u64 * 16);
            // the mean of the decibels of one noise bin is 2.5 dB under its mean power
            assert!((470..=480).contains(&r.floor_db10), "floor {}", r.floor_db10);
        }
    }

    #[test]
    fn a_steady_emitter_fires_in_its_fourth_window_and_keeps_firing() {
        let out = run(2, 14, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Flat)]);
        for (k, w) in out.iter().enumerate() {
            let s = spans(w);
            assert_eq!(s.len(), 1, "window {k}");
            let s = s[0];
            assert_eq!((s.centre_hz, s.width_hz, s.clipped, s.windows), (WIDE_CENTRE, 6_000_000, false, k as u16 + 1));
            // 15 dB over the noise power is 17.5 dB over the floor
            assert!((170..=180).contains(&s.level_db10), "level {}", s.level_db10);
            // the first window only finds it; from the second on it is watched
            assert_eq!(s.duty_pct.is_some(), k >= 1);
            if k >= 1 {
                assert_eq!(s.duty_pct, Some(100));
            }
            let d = detections(w);
            assert_eq!(d.len(), usize::from(k >= 3), "window {k}");
            if let Some(d) = d.first() {
                assert_eq!((d.centre_hz, d.width_hz, d.duty_pct, d.steady_windows, d.first_seen_us), (WIDE_CENTRE, 6_000_000, 100, k as u16, 0));
                assert_eq!(d.window_start_us, k as u64 * WINDOW as u64 * 16);
                assert_eq!(d.confidence, if k >= 10 { Confidence::Medium } else { Confidence::Low });
                assert!(d.confidence.pct() <= MAX_CONFIDENCE && d.plan.is_none());
            }
            assert_eq!((report(w).spans, report(w).detections), (1, d.len() as u16));
        }
    }

    #[test]
    fn energy_that_moves_inside_its_channel_is_still_on_air() {
        // a third of the span lit at a time, somewhere else every frame
        let out = run(3, 6, &[signal(WIDE.0, WIDE.1, 22.0, Kind::Moving { lit: 32 })]);
        for (k, w) in out.iter().enumerate() {
            let s = spans(w)[0];
            assert!(s.centre_hz.abs_diff(WIDE_CENTRE) <= 2 * BIN_HZ as u64 && s.width_hz.abs_diff(6_000_000) <= 2 * BIN_HZ, "{s:?}");
            if k >= 1 {
                assert_eq!(s.duty_pct, Some(100));
            }
            assert_eq!(detections(w).len(), usize::from(k >= 3));
        }
    }

    #[test]
    fn an_emitter_that_sends_in_packets_is_measured_and_not_ruled_steady() {
        // on for half the time
        let out = run(4, 10, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Packets { on: 30, period: 60 })]);
        for (k, w) in out.iter().enumerate() {
            let s = spans(w);
            assert_eq!((s.len(), s[0].centre_hz, s[0].width_hz), (1, WIDE_CENTRE, 6_000_000));
            if k >= 1 {
                let duty = s[0].duty_pct.unwrap();
                assert!((48..=53).contains(&duty), "window {k}: {duty} %");
            }
            assert!(detections(w).is_empty());
        }
        // 85 % of the time is still not steady with the default limit of 90
        let out = run(5, 8, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Packets { on: 51, period: 60 })]);
        assert!(out.iter().all(|w| detections(w).is_empty()));
        assert!((83..=88).contains(&spans(&out[5])[0].duty_pct.unwrap()));
    }

    #[test]
    fn an_emitter_that_stops_is_dropped_and_starts_again_from_nothing() {
        let w = WINDOW as u64;
        let mut first = signal(WIDE.0, WIDE.1, 15.0, Kind::Flat);
        first.to = 6 * w;
        let mut second = first;
        (second.from, second.to) = (8 * w, u64::MAX);
        let mut det = Detector::<BINS, 4>::new(config()).unwrap();
        let mut rng = Rng(6);
        let mut fired = Vec::new();
        let mut followed = Vec::new();
        for n in 0..14 * w {
            let f = frame(&mut rng, n, &[first, second], 0.0);
            let mut ended = false;
            det.push_frame(n * 16, &f, |e| match e {
                Event::Detection(d) => fired.push((n / w, d.steady_windows, d.first_seen_us)),
                Event::Window(_) => ended = true,
                Event::Span(_) => {}
            })
            .unwrap();
            if ended {
                followed.push(det.following());
            }
        }
        assert_eq!(followed, [1, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 1, 1, 1]);
        let again = 8 * w * 16;
        assert_eq!(fired, [(3, 3, 0), (4, 4, 0), (5, 5, 0), (11, 3, again), (12, 4, again), (13, 5, again)]);
    }

    #[test]
    fn a_span_cut_by_the_edge_of_the_band_is_reported_and_never_ruled_on() {
        let out = run(7, 8, &[signal(0, 79, 15.0, Kind::Flat), signal(200, 255, 15.0, Kind::Flat)]);
        for w in &out[1..] {
            let s = spans(w);
            assert_eq!(s.len(), 2);
            assert!(s.iter().all(|s| s.clipped && s.duty_pct == Some(100)));
            assert!(detections(w).is_empty());
        }
    }

    #[test]
    fn narrow_carriers_are_ignored_and_small_gaps_are_bridged() {
        // 15 bins = 937.5 kHz: under the 1 MHz limit
        let out = run(8, 5, &[signal(40, 54, 25.0, Kind::Flat)]);
        assert!(out.iter().all(|w| spans(w).is_empty()));
        // two halves with 4 quiet bins (250 kHz) between them are one span; with 8 (500 kHz) they are two
        let out = run(9, 3, &[signal(96, 139, 15.0, Kind::Flat), signal(144, 191, 15.0, Kind::Flat)]);
        assert_eq!(spans(&out[2]).iter().map(|s| s.width_hz).collect::<Vec<_>>(), [6_000_000]);
        let out = run(9, 3, &[signal(96, 139, 15.0, Kind::Flat), signal(148, 191, 15.0, Kind::Flat)]);
        assert_eq!(spans(&out[2]).iter().map(|s| s.width_hz).collect::<Vec<_>>(), [2_750_000, 2_750_000]);
    }

    #[test]
    fn spans_wider_than_the_limit_are_reported_and_not_ruled_on() {
        let cfg = Config { max_width_hz: 5_000_000, ..config() };
        let out = run_with::<4>(cfg, 10, 6, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Flat)], |_| 0.0);
        assert!(out.iter().all(|w| spans(w).len() == 1 && detections(w).is_empty()));
    }

    #[test]
    fn more_emitters_than_the_table_holds_are_counted_as_lost() {
        let two = [signal(20, 59, 15.0, Kind::Flat), signal(120, 199, 15.0, Kind::Flat)];
        let out = run_with::<1>(config(), 11, 6, &two, |_| 0.0);
        for (k, w) in out.iter().enumerate() {
            let s = spans(w);
            assert_eq!((s.len(), report(w).lost), (2, 1));
            // the lower one got the only place; the other is seen anew each window
            assert_eq!((s[0].windows, s[1].windows, s[1].duty_pct), (k as u16 + 1, 1, None));
            assert_eq!(detections(w).len(), usize::from(k >= 3));
        }
        let out = run_with::<4>(config(), 11, 6, &two, |_| 0.0);
        assert_eq!((detections(&out[5]).len(), report(&out[5]).lost), (2, 0));
    }

    static PLANS: [Plan; 2] = [
        Plan { name: "narrow", channels_hz: &[5_801_000_000], min_width_hz: 1_000_000, max_width_hz: 3_000_000 },
        Plan { name: "made-up", channels_hz: &[5_795_000_000, 5_801_700_000], min_width_hz: 4_000_000, max_width_hz: 8_000_000 },
    ];

    #[test]
    fn a_plan_labels_a_steady_emitter_and_changes_nothing_else() {
        let cfg = Config { plans: &PLANS, ..config() };
        let with = run_with::<4>(cfg, 2, 5, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Flat)], |_| 0.0);
        let without = run(2, 5, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Flat)]);
        let (a, b) = (detections(&with[4])[0], detections(&without[4])[0]);
        // 6 MHz is too wide for the first plan; the second has a channel 700 kHz away
        assert_eq!(a.plan, Some(PlanMatch { plan: "made-up", channel: 1 }));
        assert_eq!(Steady { plan: None, ..a }, b);
        // 1.2 MHz away with a tolerance of 1 MHz: no label
        let cfg = Config { plans: &PLANS, ..config() };
        let off = run_with::<4>(cfg, 2, 5, &[signal(WIDE.0 + 30, WIDE.1 + 30, 15.0, Kind::Flat)], |_| 0.0);
        assert_eq!(detections(&off[4])[0].plan, None);
    }

    #[test]
    fn a_gain_step_restarts_the_count() {
        // the receiver gains 10 dB from window 5 on
        let out = run_with::<4>(config(), 12, 10, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Flat)], |w| if w >= 5 { 10.0 } else { 0.0 });
        let fired: Vec<_> = out.iter().map(|w| detections(w).first().map(|d| d.steady_windows)).collect();
        assert_eq!(fired, [None, None, None, Some(3), Some(4), None, None, None, Some(3), Some(4)]);
        let moved: Vec<_> = out.iter().map(|w| report(w).floor_moved).collect();
        assert_eq!(moved, [false, false, false, false, false, true, false, false, false, false]);
        assert_eq!(spans(&out[5])[0].duty_pct, None);
        // it is followed throughout, and its level over the floor does not change
        assert_eq!(spans(&out[9])[0].windows, 10);
        assert!(spans(&out[9])[0].level_db10.abs_diff(spans(&out[2])[0].level_db10) <= 3);
    }

    #[test]
    fn how_weak_a_steady_emitter_may_be_on_this_model() {
        // per-bin level over the noise power, flat across 6 MHz
        let mut seen = Vec::new();
        for snr_db in [0.0, 2.0, 4.0, 6.0, 8.0] {
            let out = run(13, 6, &[signal(WIDE.0, WIDE.1, snr_db, Kind::Flat)]);
            let s = spans(&out[5]);
            let found = s.len() == 1 && s[0].centre_hz == WIDE_CENTRE && s[0].width_hz == 6_000_000;
            let duty = s.first().and_then(|s| s.duty_pct);
            let fired = !detections(&out[5]).is_empty();
            println!("{snr_db} dB per bin: span found {found}, level {:?}, on air {duty:?} %, fired {fired}", s.first().map(|s| s.level_db10));
            seen.push((found, fired));
        }
        // On this model: seen as a span from 2 dB per bin, ruled steady from 6 dB. Between
        // the two the mean shows it and the single frames too often do not. A property
        // of the model and of the default thresholds, not a sensitivity figure.
        assert_eq!(seen, [(false, false), (true, false), (true, false), (true, true), (true, true)]);
    }

    #[test]
    fn configurations_that_cannot_work_are_refused() {
        let ok = config();
        assert!(Detector::<BINS, 4>::new(ok).is_ok());
        assert_eq!(Detector::<4, 4>::new(ok).err(), Some(ConfigError::Bins));
        assert_eq!(Detector::<8192, 4>::new(ok).err(), Some(ConfigError::Bins));
        assert_eq!(Detector::<BINS, 4>::new(Config { bin_hz: 0, ..ok }).err(), Some(ConfigError::Geometry));
        assert_eq!(Detector::<BINS, 4>::new(Config::new(FIRST_HZ, BIN_HZ, 0)).err(), Some(ConfigError::Geometry));
        assert_eq!(Detector::<BINS, 4>::new(Config { window_frames: 15, ..ok }).err(), Some(ConfigError::Window));
        assert_eq!(Detector::<BINS, 4>::new(Config { window_frames: 60_001, ..ok }).err(), Some(ConfigError::Window));
        assert_eq!(Detector::<BINS, 4>::new(Config { min_duty_pct: 101, ..ok }).err(), Some(ConfigError::Threshold));
        assert_eq!(Detector::<BINS, 4>::new(Config { mean_threshold_db10: -1, ..ok }).err(), Some(ConfigError::Threshold));
        assert_eq!(Detector::<BINS, 4>::new(Config { min_width_hz: 9, max_width_hz: 8, ..ok }).err(), Some(ConfigError::Threshold));
        assert_eq!(Detector::<BINS, 4>::new(Config { min_windows: 0, ..ok }).err(), Some(ConfigError::Threshold));
        assert_eq!(Detector::<BINS, 4>::new(Config { medium_windows: 2, ..ok }).err(), Some(ConfigError::Threshold));
        // the default window is about 400 ms, within the limits whatever the frame period
        assert_eq!(Config::new(0, 1, 16).window_frames, 25_000);
        assert_eq!(Config::new(0, 1, 1).window_frames, MAX_WINDOW_FRAMES);
        assert_eq!(Config::new(0, 1, 100_000).window_frames, MIN_WINDOW_FRAMES);

        let mut det = Detector::<BINS, 4>::new(ok).unwrap();
        assert_eq!(det.push_frame(0, &[0; 10], |_| panic!("no window")), Err(FrameError::WrongLength));
        assert_eq!(det.pending_frames(), 0);
    }

    #[test]
    fn the_longest_window_at_full_scale_does_not_overflow() {
        let cfg = Config { window_frames: MAX_WINDOW_FRAMES, ..Config::new(0, 1_000_000, 16) };
        let mut det = Detector::<8, 2>::new(cfg).unwrap();
        let mut windows = 0;
        for n in 0..2 * MAX_WINDOW_FRAMES as u64 {
            det.push_frame(n, &[i16::MAX; 8], |e| {
                if let Event::Window(r) = e {
                    windows += 1;
                    assert_eq!((r.floor_db10, r.spans), (i16::MAX, 0));
                }
            })
            .unwrap();
        }
        assert_eq!(windows, 2);
        let mut det = Detector::<8, 2>::new(cfg).unwrap();
        for n in 0..MAX_WINDOW_FRAMES as u64 {
            det.push_frame(n, &[i16::MIN; 8], |_| {}).unwrap();
        }
        assert_eq!(det.windows(), 1);
    }
}
