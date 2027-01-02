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
//! 5. **Rhythm.** For a span that comes and goes, the frames between one start and the
//!    next are kept, and their median is its period if most of them agree with it. A
//!    span that keeps one period, window after window, is a periodic emitter.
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
//! ## The second rule
//!
//! [`PERIODIC_RULE_NAME`] version [`PERIODIC_RULE_VERSION`], highest confidence
//! [`PERIODIC_MAX_CONFIDENCE`]. A transmitter that shares its channel in time, sending
//! for a fixed part of a fixed frame, is not steady and is not a hopper; the first rule
//! measures its share of air time and says nothing. This rule fires on a span that is on
//! air for between 10 % and 90 % of the frames, comes on at least eight times in a
//! window, and whose starts are evenly spaced with the same period, window after window.
//!
//! **It says "an emitter here switches on and off at a fixed period", nothing more.**
//! Declared false positives: every transmitter with a fixed frame timing in the band
//! watched — a time-division cellular or fixed-wireless link, a cordless telephone, a
//! wireless audio or video sender, a network carrying a stream at a steady rate, a
//! pulsed radar — and a steady emitter interrupted at regular intervals by something
//! else. No frame timing of any real video link is built in or was used to choose the
//! thresholds; none has been measured here.
//!
//! What it cannot resolve: a period shorter than four frames, an off time shorter than
//! two frames (taken for on air), an on time shorter than two frames (taken for a noise
//! spike), and more starts in a window than it keeps (the first 48 intervals are judged).
//!
//! A [`Plan`] is a list of channel centres supplied by the caller. If a steady emitter
//! sits on one, the detection names the plan and the channel; that is a label, and it
//! raises no confidence. **No plan is built in.** The published channel tables for
//! analog video on 5.8 GHz were found only in GPL-licensed projects; frequencies are
//! facts, but the choice to copy such a table in is left to the owner.
//!
//! ## Limits
//!
//! - Its tests are on synthetic spectra and synthetic samples. It has fired on published
//!   recordings of analog video, each far shorter than a window and repeated to fill it
//!   (`capture-replay` has the table); how still a real signal holds over seconds has
//!   not been tried, nor any digital video link. No detection or false-alarm rate
//!   is claimed. Every threshold is a starting value chosen here.
//! - A window should be many pictures long: over a few milliseconds the width of an analog
//!   video signal moves by more than [`Config::width_tolerance_hz`] allows.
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

mod follow;
pub use follow::{Follower, Taken};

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

/// The second rule: an emitter that switches on and off at a fixed period.
pub const PERIODIC_RULE_NAME: &str = "periodic-emitter";
/// Changes whenever the second rule's result for some input could change.
pub const PERIODIC_RULE_VERSION: u16 = 1;
/// The highest confidence the second rule reports, 0 to 100.
pub const PERIODIC_MAX_CONFIDENCE: u8 = 40;
/// Intervals between starts kept per span and window. Later ones are counted, not judged.
pub const CADENCE_INTERVALS: usize = 48;
/// The shortest period the second rule accepts, frames.
pub const MIN_PERIOD_FRAMES: u16 = 4;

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
    /// A span that was on air is off air once it has been below the limit for more than
    /// this many frames in a row. One quiet frame inside a transmission is not a pause.
    pub cadence_gap_frames: u8,
    /// Share of frames on air below which the second rule does not apply, percent. Above
    /// [`min_duty_pct`](Self::min_duty_pct) the first rule applies instead.
    pub periodic_min_duty_pct: u8,
    /// Times a span must come on air in a window for its period to be judged.
    pub min_starts: u16,
    /// How far an interval may be from the median and still agree with it, percent of
    /// the median (never less than one frame). Also how far the period may move from one
    /// window to the next.
    pub period_tolerance_pct: u8,
    /// Share of the kept intervals that must agree with the median, percent.
    pub regular_pct: u8,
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
            cadence_gap_frames: 1,
            periodic_min_duty_pct: 10,
            min_starts: 8,
            period_tolerance_pct: 10,
            regular_pct: 80,
            plans: &[],
            plan_tolerance_hz: 1_000_000,
        }
    }
}

impl Config {
    /// A set-up for narrow emitters: spans from one bin wide up to 1 MHz, for bins a few
    /// kilohertz wide. Where [`Config::new`] states its widths in megahertz, this states
    /// them in bins, because a remote key, an alarm sensor or a held carrier below 1 GHz
    /// is tens of kilohertz wide and a band there is a few megahertz.
    ///
    /// A gap of up to two bins inside a span is bridged; a span is the same one as in
    /// the window before if its centre moved by no more than two bins and its width by
    /// no more than four. Every other figure is [`Config::new`]'s. All of them are
    /// chosen by hand on made-up spectra and none on a recording.
    pub const fn narrow(first_bin_hz: u64, bin_hz: u32, frame_us: u32) -> Self {
        let wide = Config::new(first_bin_hz, bin_hz, frame_us);
        Config {
            merge_hz: bin_hz.saturating_mul(2),
            min_width_hz: bin_hz,
            // where the wide set-up begins; never under the narrowest span
            max_width_hz: if bin_hz > NARROW_MAX_WIDTH_HZ { bin_hz } else { NARROW_MAX_WIDTH_HZ },
            centre_tolerance_hz: bin_hz.saturating_mul(2),
            width_tolerance_hz: bin_hz.saturating_mul(4),
            plan_tolerance_hz: bin_hz.saturating_mul(2),
            ..wide
        }
    }
}

/// The widest span [`Config::narrow`] rules on, Hz: the narrowest [`Config::new`] does.
pub const NARROW_MAX_WIDTH_HZ: u32 = 1_000_000;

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
    /// Times it came on air in this window. 0 when its time on air is not known.
    pub starts: u16,
    /// The median time from one start to the next in this window, microseconds, if it
    /// came on air at least three times and most of those intervals agree with the
    /// median. Good to one frame. `None` when its time on air is not known.
    pub period_us: Option<u32>,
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

/// The second rule fired: a span that switches on and off at a fixed period.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Periodic {
    pub window_start_us: u64,
    /// Start of the window the span was first seen in.
    pub first_seen_us: u64,
    pub centre_hz: u64,
    pub width_hz: u32,
    /// Mean level of the span over the floor, tenths of a decibel.
    pub level_db10: i16,
    /// Share of this window's frames it was on air, percent.
    pub duty_pct: u8,
    /// The median time from one start to the next in this window, microseconds. Good to
    /// one frame.
    pub period_us: u32,
    /// Times it came on air in this window.
    pub starts: u16,
    /// Windows in a row with this period, this one included.
    pub periodic_windows: u16,
    pub confidence: Confidence,
    /// The channel it sits on, if the caller supplied a plan that has one there.
    pub plan: Option<PlanMatch>,
}

impl Periodic {
    /// 0 to 100, never above [`PERIODIC_MAX_CONFIDENCE`].
    pub const fn confidence_pct(&self) -> u8 {
        let pct = self.confidence.pct();
        if pct > PERIODIC_MAX_CONFIDENCE { PERIODIC_MAX_CONFIDENCE } else { pct }
    }
}

/// What the detector hands on. For one span of one window: the span, then at most one of
/// the two rules. The window's report comes last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Span(Span),
    Detection(Steady),
    Periodic(Periodic),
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
    row: Row,
    on_frames: u32,
    /// On air as of the last frame, after the gap rule.
    on: bool,
    on_run: u8,
    off_run: u8,
    /// Frame of this window it last came on air in.
    last_start: Option<u32>,
    starts: u16,
    kept: u8,
    intervals: [u16; CADENCE_INTERVALS],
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
        row: Row::new(0),
        on_frames: 0,
        on: false,
        on_run: 0,
        off_run: 0,
        last_start: None,
        starts: 0,
        kept: 0,
        intervals: [0; CADENCE_INTERVALS],
    };

    /// The median interval between starts, in frames, if there are two or more and
    /// enough of them agree with it. Whether there were starts enough is the rule's.
    fn period(&self, cfg: &Config) -> Option<u16> {
        let n = self.kept as usize;
        if n < 2 {
            return None;
        }
        let mut sorted = self.intervals;
        sorted[..n].sort_unstable();
        let median = sorted[n / 2];
        if median < MIN_PERIOD_FRAMES {
            return None;
        }
        let tol = tolerance(median, cfg);
        let agree = sorted[..n].iter().filter(|&&x| x.abs_diff(median) <= tol).count();
        (agree * 100 >= n * cfg.regular_pct as usize).then_some(median)
    }
}

/// How far from `period` an interval may be: frames.
fn tolerance(period: u16, cfg: &Config) -> u16 {
    core::cmp::max(1, (period as u32 * cfg.period_tolerance_pct as u32 / 100) as u16)
}

/// How far from `period_us` the next window's period may be, microseconds: the same
/// share, and never less than one frame. For periods that are whole frames this is the
/// same test as [`tolerance`] makes in frames.
fn period_tolerance_us(period_us: u32, cfg: &Config) -> u64 {
    core::cmp::max(cfg.frame_us as u64, period_us as u64 * cfg.period_tolerance_pct as u64 / 100)
}

/// Whether the thresholds of `cfg` can be worked with.
fn thresholds_ok(cfg: &Config) -> bool {
    !(cfg.mean_threshold_db10 < 0
        || cfg.peak_threshold_db10 < 0
        || cfg.floor_step_db10 < 0
        || cfg.min_duty_pct > 100
        || cfg.periodic_min_duty_pct > cfg.min_duty_pct
        || cfg.period_tolerance_pct > 100
        || cfg.regular_pct > 100
        || cfg.min_starts < 3
        || cfg.min_width_hz > cfg.max_width_hz
        || cfg.min_windows == 0
        || cfg.medium_windows < cfg.min_windows)
}

/// The first channel of the caller's plans that an emitter of this centre and width
/// sits on.
fn plan_of(cfg: &Config, centre_hz: u64, width_hz: u32) -> Option<PlanMatch> {
    for plan in cfg.plans {
        if width_hz < plan.min_width_hz || width_hz > plan.max_width_hz {
            continue;
        }
        for (k, &ch) in plan.channels_hz.iter().enumerate().take(256) {
            if centre_hz.abs_diff(ch) <= cfg.plan_tolerance_hz as u64 {
                return Some(PlanMatch { plan: plan.name, channel: k as u8 });
            }
        }
    }
    None
}

/// What the rules keep of one span from window to window. The detector that reads
/// spectra and the [`Follower`] that is handed measured spans both judge with this, so
/// the two cannot come to differ.
#[derive(Debug, Clone, Copy)]
struct Row {
    first_seen_us: u64,
    windows: u16,
    steady_windows: u16,
    periodic_windows: u16,
    /// The period of the window before, microseconds, while `periodic_windows` is not 0.
    period_us: u32,
}

impl Row {
    /// For a span first seen in the window that began at `first_seen_us`.
    const fn new(first_seen_us: u64) -> Row {
        Row { first_seen_us, windows: 0, steady_windows: 0, periodic_windows: 0, period_us: 0 }
    }

    /// One more window of the span, as measured. Writes into `span` how many windows in
    /// a row that makes, and returns the rule that fires on it, if one does.
    fn take(&mut self, cfg: &Config, span: &mut Span, plan: Option<PlanMatch>) -> Option<Event> {
        let duty = span.duty_pct;
        let steady = !span.clipped && duty.is_some_and(|d| d >= cfg.min_duty_pct);
        self.steady_windows = if steady { self.steady_windows.saturating_add(1) } else { 0 };
        // the second rule: between the two duty limits, with enough evenly spaced starts
        let between = !span.clipped && duty.is_some_and(|d| d >= cfg.periodic_min_duty_pct && d < cfg.min_duty_pct);
        let period = if between && span.starts >= cfg.min_starts { span.period_us } else { None };
        self.periodic_windows = match period {
            Some(p) if self.periodic_windows > 0 && p.abs_diff(self.period_us) as u64 <= period_tolerance_us(self.period_us, cfg) => {
                self.periodic_windows.saturating_add(1)
            }
            Some(_) => 1,
            None => 0,
        };
        self.period_us = period.unwrap_or(0);
        self.windows = self.windows.saturating_add(1);
        span.windows = self.windows;
        if span.width_hz > cfg.max_width_hz {
            return None;
        }
        let confidence = |windows: u16| if windows >= cfg.medium_windows { Confidence::Medium } else { Confidence::Low };
        if self.steady_windows >= cfg.min_windows {
            Some(Event::Detection(Steady {
                window_start_us: span.window_start_us,
                first_seen_us: self.first_seen_us,
                centre_hz: span.centre_hz,
                width_hz: span.width_hz,
                level_db10: span.level_db10,
                duty_pct: duty.unwrap_or(0),
                steady_windows: self.steady_windows,
                confidence: confidence(self.steady_windows),
                plan,
            }))
        } else if self.periodic_windows >= cfg.min_windows {
            Some(Event::Periodic(Periodic {
                window_start_us: span.window_start_us,
                first_seen_us: self.first_seen_us,
                centre_hz: span.centre_hz,
                width_hz: span.width_hz,
                level_db10: span.level_db10,
                duty_pct: duty.unwrap_or(0),
                period_us: self.period_us,
                starts: span.starts,
                periodic_windows: self.periodic_windows,
                confidence: confidence(self.periodic_windows),
                plan,
            }))
        } else {
            None
        }
    }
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
        if !thresholds_ok(&cfg) {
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
                    t.off_run = 0;
                    t.on_run = t.on_run.saturating_add(1);
                    // one frame alone may be a noise spike; the second says it came on
                    // air, in the frame before this one
                    if !t.on && t.on_run >= 2 {
                        t.on = true;
                        t.starts = t.starts.saturating_add(1);
                        let at = self.frames.saturating_sub(1);
                        if let Some(prev) = t.last_start {
                            if (t.kept as usize) < CADENCE_INTERVALS {
                                t.intervals[t.kept as usize] = core::cmp::min(at.saturating_sub(prev), u16::MAX as u32) as u16;
                                t.kept += 1;
                            }
                        }
                        t.last_start = Some(at);
                    }
                } else {
                    t.on_run = 0;
                    if t.on {
                        t.off_run = t.off_run.saturating_add(1);
                        if t.off_run > self.cfg.cadence_gap_frames {
                            t.on = false;
                        }
                    }
                }
            }
        }
        self.frames += 1;
        if self.frames == self.cfg.window_frames {
            self.close(sink);
        }
        Ok(())
    }

    /// End the window: find the spans, match them to the ones followed, apply the rule.
    fn close(&mut self, mut sink: impl FnMut(Event)) {
        let frames = self.frames;
        for (m, &s) in self.mean.iter_mut().zip(&self.sum) {
            // rounded down, not toward zero: the same whichever side of the reference's zero
            *m = s.div_euclid(frames as i32) as i16;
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
            let level_db10 = (level_sum.div_euclid(bins as i64) - floor as i64) as i16;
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

            let mut span =
                Span { window_start_us: self.start_us, centre_hz, width_hz, level_db10, duty_pct: None, clipped, windows: 1, starts: 0, period_us: None };
            let plan = plan_of(&self.cfg, centre_hz, width_hz);
            let fired = match best {
                Some(k) => {
                    let t = &mut self.tracks[k];
                    if t.watched && measured {
                        span.duty_pct = Some((t.on_frames as u64 * 100 / frames as u64) as u8);
                        span.starts = t.starts;
                        span.period_us = t.period(&self.cfg).map(|p| (p as u32).saturating_mul(self.cfg.frame_us));
                    }
                    t.seen = true;
                    t.first_bin = first as u16;
                    t.last_bin = last as u16;
                    t.centre_hz = centre_hz;
                    t.width_hz = width_hz;
                    t.row.take(&self.cfg, &mut span, plan)
                }
                None => {
                    // seen for the first time: nothing is known of its time on air yet
                    let mut row = Row::new(self.start_us);
                    let fired = row.take(&self.cfg, &mut span, plan);
                    match self.tracks.iter_mut().find(|t| !t.active) {
                        Some(t) => {
                            *t = Track { active: true, seen: true, first_bin: first as u16, last_bin: last as u16, centre_hz, width_hz, row, ..Track::EMPTY };
                        }
                        None => lost += 1,
                    }
                    fired
                }
            };
            spans += 1;
            sink(Event::Span(span));
            if let Some(e) = fired {
                detections += u16::from(matches!(e, Event::Detection(_)));
                sink(e);
            }
        }

        for t in self.tracks.iter_mut() {
            if t.active && !t.seen {
                t.active = false;
            }
            t.on_frames = 0;
            (t.starts, t.kept, t.last_start) = (0, 0, None);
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
        /// Flat, on or off for 20 frames at a time by a coin toss: no period.
        Irregular,
        /// As `Packets`, with one period up to a frame and another from it.
        TwoPeriods { on: u64, first: u64, second: u64, change: u64 },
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
                    Kind::Irregular => ((n / 20).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) & 1 == 0,
                    Kind::TwoPeriods { on, first, second, change } => n % (if n < change { first } else { second }) < on,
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

    fn periodic(w: &[Event]) -> Vec<Periodic> {
        w.iter().filter_map(|e| if let Event::Periodic(p) = e { Some(*p) } else { None }).collect()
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
    fn a_span_is_measured_the_same_whatever_the_reference_of_the_levels() {
        // Sixteen bins of 1 MHz. Six of them 20 dB up, every other one of those a tenth
        // more; every level a tenth lower on every other frame. So no bin's mean is a
        // whole number, and neither is the span's. Run on references that put the levels
        // above zero, below it, and on both sides of it.
        let spans = |base: i16| {
            let mut cfg = Config::new(2_400_500_000, 1_000_000, 250);
            cfg.window_frames = 16;
            let mut det = Detector::<16, 4>::new(cfg).unwrap();
            let mut got = Vec::new();
            for f in 0..64u64 {
                let mut bins = [base - (f % 2) as i16; 16];
                bins[4..=9].iter_mut().enumerate().for_each(|(j, b)| *b += 201 + (j % 2) as i16);
                det.push_frame(f * 250, &bins, |e| match e {
                    Event::Span(s) => got.push((s.window_start_us, s.centre_hz, s.width_hz, s.level_db10, s.duty_pct, s.windows)),
                    Event::Window(w) => assert_eq!(w.floor_db10, base - 1, "the floor is the mean rounded down"),
                    _ => {}
                })
                .unwrap();
            }
            got
        };
        let above = spans(300);
        assert_eq!(above.len(), 4);
        assert_eq!(above[1], (4_000, 2_407_000_000, 6_000_000, 201, Some(100), 2));
        for base in [0, -100, -150, -1_000] {
            assert_eq!(spans(base), above, "on a reference {base} tenths of a dB from the first");
        }
    }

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
    fn an_emitter_that_switches_at_a_fixed_period_fires_the_second_rule() {
        // on for 25 frames of every 50: a period of 800 µs, ten starts a window
        let out = run(40, 14, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Packets { on: 25, period: 50 })]);
        for (k, w) in out.iter().enumerate() {
            assert!(detections(w).is_empty(), "never steady");
            let p = periodic(w);
            // one window to see it, three to measure its rhythm
            if k < 3 {
                assert!(p.is_empty(), "window {k}");
                continue;
            }
            assert_eq!(p.len(), 1, "window {k}");
            let p = p[0];
            assert_eq!((p.period_us, p.starts, p.periodic_windows), (800, 10, k as u16));
            assert_eq!((p.centre_hz, p.width_hz, p.first_seen_us, p.window_start_us), (WIDE_CENTRE, 6_000_000, 0, k as u64 * WINDOW as u64 * 16));
            assert!((48..=53).contains(&p.duty_pct), "{}", p.duty_pct);
            assert_eq!(p.confidence, if k >= 10 { Confidence::Medium } else { Confidence::Low });
            assert_eq!(p.confidence_pct(), if k >= 10 { 40 } else { 30 });
            assert!(p.confidence_pct() <= PERIODIC_MAX_CONFIDENCE);
            // the span comes first, then the rule, then the window's report
            assert!(matches!(w[..], [Event::Span(_), Event::Periodic(_), Event::Window(_)]));
        }
        assert_eq!((PERIODIC_RULE_NAME, PERIODIC_RULE_VERSION), ("periodic-emitter", 1));
    }

    #[test]
    fn an_emitter_that_comes_and_goes_without_a_period_fires_neither_rule() {
        let out = run(41, 12, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Irregular)]);
        let mut duties = Vec::new();
        for w in &out[1..] {
            assert!(detections(w).is_empty() && periodic(w).is_empty());
            duties.push(spans(w)[0].duty_pct.unwrap());
        }
        assert!(duties.iter().all(|d| (25..=75).contains(d)), "on air about half the time, as the periodic one was: {duties:?}");
    }

    #[test]
    fn a_period_that_changes_restarts_the_count() {
        // 50 frames for five windows, then 40
        let change = 5 * WINDOW as u64;
        let out = run(42, 12, &[signal(WIDE.0, WIDE.1, 15.0, Kind::TwoPeriods { on: 25, first: 50, second: 40, change })]);
        let fired: Vec<(usize, u32, u16)> = out.iter().enumerate().flat_map(|(k, w)| periodic(w).into_iter().map(move |p| (k, p.period_us, p.periodic_windows))).collect();
        assert_eq!(fired, [(3, 800, 3), (4, 800, 4), (7, 640, 3), (8, 640, 4), (9, 640, 5), (10, 640, 6), (11, 640, 7)]);
    }

    #[test]
    fn the_second_rule_leaves_alone_what_is_steady_or_nearly_silent_or_alone_in_one_frame() {
        // on for 46 frames of 50: steady by the first rule, and not both
        let out = run(43, 8, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Packets { on: 46, period: 50 })]);
        assert!(out.iter().all(|w| periodic(w).is_empty()));
        assert_eq!(out.iter().filter(|w| !detections(w).is_empty()).count(), 5);

        // never off: nothing to time
        let out = run(44, 8, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Flat)]);
        assert!(out.iter().all(|w| periodic(w).is_empty()));

        // one frame in every 50: each is taken for a noise spike, so it never came on air
        let out = run(45, 8, &[signal(WIDE.0, WIDE.1, 25.0, Kind::Packets { on: 1, period: 50 })]);
        assert!(out.iter().all(|w| periodic(w).is_empty() && detections(w).is_empty()));

        // a pause of one frame in every 50 is no pause: on air throughout, steady
        let out = run(46, 8, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Packets { on: 49, period: 50 })]);
        assert!(out.iter().all(|w| periodic(w).is_empty()));
        assert!(!detections(&out[7]).is_empty());
    }

    #[test]
    fn more_starts_than_are_kept_are_counted_and_the_first_ones_judged() {
        // on for 3 frames of every 6: 83 starts a window, 48 intervals kept
        let out = run(47, 6, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Packets { on: 3, period: 6 })]);
        let p = periodic(&out[5]);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].period_us, 6 * 16);
        assert!((82..=84).contains(&p[0].starts), "{}", p[0].starts);
        assert!(p[0].starts as usize > CADENCE_INTERVALS);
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
                Event::Span(_) | Event::Periodic(_) => {}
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
        assert_eq!(Detector::<BINS, 4>::new(Config { periodic_min_duty_pct: 91, ..ok }).err(), Some(ConfigError::Threshold));
        assert_eq!(Detector::<BINS, 4>::new(Config { period_tolerance_pct: 101, ..ok }).err(), Some(ConfigError::Threshold));
        assert_eq!(Detector::<BINS, 4>::new(Config { regular_pct: 101, ..ok }).err(), Some(ConfigError::Threshold));
        assert_eq!(Detector::<BINS, 4>::new(Config { min_starts: 2, ..ok }).err(), Some(ConfigError::Threshold));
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

    // ---- spans measured elsewhere: the follower ----

    const WINDOW_US: u32 = WINDOW * 16;

    /// Hand a follower every span the detector reported, window by window, leaving out
    /// the windows `skip` names. Per window: what the follower reported, and how many
    /// spans it had no room for.
    fn follow<const M: usize>(cfg: Config, out: &[Vec<Event>], skip: impl Fn(usize) -> bool) -> Vec<(Vec<Event>, u16)> {
        let mut f = Follower::<M>::new(cfg).unwrap();
        out.iter()
            .enumerate()
            .map(|(k, w)| {
                let (mut got, mut no_room) = (Vec::new(), 0);
                for s in spans(w).into_iter().filter(|_| !skip(k)) {
                    // the count the measuring side kept is not read
                    let taken = f.span(Span { windows: 0, ..s }, WINDOW_US, |e| got.push(e));
                    no_room += u16::from(taken == Taken::NoRoom);
                }
                (got, no_room)
            })
            .collect()
    }

    /// The follower reports what the detector reported, window for window. Returns how
    /// often each rule fired.
    fn same<const M: usize>(what: &str, cfg: Config, out: &[Vec<Event>]) -> (usize, usize) {
        let followed = follow::<M>(cfg, out, |_| false);
        let (mut steady, mut rhythm) = (0, 0);
        for (k, (w, (got, no_room))) in out.iter().zip(&followed).enumerate() {
            assert_eq!(got[..], w[..w.len() - 1], "{what}, window {k}");
            assert_eq!(*no_room, report(w).lost, "{what}, window {k}");
            steady += detections(w).len();
            rhythm += periodic(w).len();
        }
        (steady, rhythm)
    }

    #[test]
    fn the_follower_comes_to_what_the_detector_came_to() {
        let w = WINDOW as u64;
        let flat = signal(WIDE.0, WIDE.1, 15.0, Kind::Flat);
        let mut stops = flat;
        stops.to = 6 * w;
        let mut returns = flat;
        returns.from = 8 * w;
        let cfg = config();
        assert_eq!(same::<4>("steady", cfg, &run(1, 6, &[flat])), (3, 0));
        assert_eq!(same::<4>("moving", cfg, &run(3, 6, &[signal(WIDE.0, WIDE.1, 22.0, Kind::Moving { lit: 32 })])), (3, 0));
        assert_eq!(same::<4>("fixed period", cfg, &run(40, 14, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Packets { on: 25, period: 50 })])), (0, 11));
        let changes = Kind::TwoPeriods { on: 25, first: 50, second: 40, change: 7 * w };
        assert_eq!(same::<4>("period changes", cfg, &run(41, 14, &[signal(WIDE.0, WIDE.1, 15.0, changes)])), (0, 9));
        assert_eq!(same::<4>("no period", cfg, &run(42, 8, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Irregular)])), (0, 0));
        assert_eq!(same::<4>("stops and returns", cfg, &run_with::<4>(cfg, 6, 14, &[stops, returns], |_| 0.0)), (6, 0));
        let stepped = run_with::<4>(cfg, 12, 10, &[flat], |k| if k >= 5 { 10.0 } else { 0.0 });
        assert_eq!(same::<4>("gain step", cfg, &stepped), (4, 0));
        let two = [signal(20, 59, 15.0, Kind::Flat), signal(120, 199, 15.0, Kind::Flat)];
        assert_eq!(same::<1>("one place", cfg, &run_with::<1>(cfg, 11, 6, &two, |_| 0.0)), (3, 0));
        assert_eq!(same::<4>("two emitters", cfg, &run_with::<4>(cfg, 11, 6, &two, |_| 0.0)), (6, 0));
        let planned = Config { plans: &PLANS, ..cfg };
        assert_eq!(same::<4>("a plan", planned, &run_with::<4>(planned, 2, 5, &[flat], |_| 0.0)), (2, 0));
        // cut by the edge of the band, and wider than is ruled on: reported, never ruled on
        assert_eq!(same::<4>("at the edge", cfg, &run(8, 6, &[signal(0, 60, 15.0, Kind::Flat)])), (0, 0));
        let narrow = Config { max_width_hz: 4_000_000, ..cfg };
        assert_eq!(same::<4>("too wide", narrow, &run_with::<4>(narrow, 9, 6, &[flat], |_| 0.0)), (0, 0));
    }

    #[test]
    fn a_span_that_never_arrived_starts_the_count_again() {
        let out = run(1, 9, &[signal(WIDE.0, WIDE.1, 15.0, Kind::Flat)]);
        let got = follow::<4>(config(), &out, |k| k == 4);
        let fired: Vec<_> = got.iter().map(|(e, _)| detections(e).first().map(|d| (d.steady_windows, d.first_seen_us))).collect();
        // Window 4 is not known. Window 5's span was measured on air, so it is the first
        // of a new row of three, first seen where that row begins.
        let again = 5 * WINDOW_US as u64;
        assert_eq!(fired, [None, None, None, Some((3, 0)), None, None, None, Some((3, again)), Some((4, again))]);
        let counted: Vec<_> = got.iter().map(|(e, _)| spans(e).first().map(|s| s.windows)).collect();
        assert_eq!(counted, [Some(1), Some(2), Some(3), Some(4), None, Some(1), Some(2), Some(3), Some(4)]);
    }

    /// A span as a unit would report it for window `window`: 6 MHz wide, 15 dB up.
    fn seen(window: u64, centre_hz: u64, duty_pct: Option<u8>) -> Span {
        let window_start_us = window * WINDOW_US as u64;
        Span { window_start_us, centre_hz, width_hz: 6_000_000, level_db10: 150, duty_pct, clipped: false, windows: 0, starts: 0, period_us: None }
    }

    /// Hand one span over and return what was done with it and the count it was given.
    fn hand<const M: usize>(f: &mut Follower<M>, span: Span) -> (Taken, Option<u16>) {
        let mut windows = None;
        let taken = f.span(span, WINDOW_US, |e| {
            if let Event::Span(s) = e {
                windows = Some(s.windows);
            }
        });
        (taken, windows)
    }

    #[test]
    fn a_span_of_a_window_already_passed_is_left_out() {
        let at = 5_801_000_000;
        let mut f = Follower::<4>::new(config()).unwrap();
        assert_eq!(hand(&mut f, seen(0, at, None)), (Taken::Fresh, Some(1)));
        assert_eq!(hand(&mut f, seen(1, at, Some(100))), (Taken::Continued, Some(2)));
        assert_eq!(hand(&mut f, seen(3, at, Some(100))), (Taken::Fresh, Some(1)));
        // window 2's span comes after window 3's: not reported, and nothing changes
        assert_eq!(hand(&mut f, seen(2, at, Some(100))), (Taken::Late, None));
        assert_eq!(hand(&mut f, seen(4, at, Some(100))), (Taken::Continued, Some(2)));
        // a window that began a frame before the newest is not late; one more microsecond is
        let mut early = seen(4, at + 20_000_000, None);
        early.window_start_us -= 16;
        assert_eq!(hand(&mut f, early).0, Taken::Fresh);
        early.window_start_us -= 1;
        assert_eq!(hand(&mut f, early).0, Taken::Late);
    }

    #[test]
    fn the_next_window_is_the_one_that_begins_where_the_last_ended_to_within_a_frame() {
        let at = 5_801_000_000;
        for (off, taken) in [(0i64, Taken::Continued), (16, Taken::Continued), (-16, Taken::Continued), (17, Taken::Fresh), (-17, Taken::Fresh)] {
            let mut f = Follower::<4>::new(config()).unwrap();
            assert_eq!(hand(&mut f, seen(3, at, None)).0, Taken::Fresh);
            let mut next = seen(4, at, Some(100));
            next.window_start_us = next.window_start_us.checked_add_signed(off).unwrap();
            assert_eq!(hand(&mut f, next).0, taken, "{off} µs");
        }
        // the window's own length is what says where it ended
        let mut f = Follower::<4>::new(config()).unwrap();
        assert_eq!(f.span(seen(3, at, None), WINDOW_US / 2, |_| {}), Taken::Fresh);
        assert_eq!(hand(&mut f, seen(4, at, Some(100))).0, Taken::Fresh);
    }

    #[test]
    fn the_same_span_is_the_nearest_in_centre_within_the_tolerances() {
        let at = 5_801_000_000u64;
        let mut f = Follower::<4>::new(config()).unwrap();
        // one span for two windows, and from the second a neighbour 800 kHz up
        hand(&mut f, seen(0, at - 400_000, None));
        assert_eq!(hand(&mut f, seen(1, at - 400_000, Some(100))), (Taken::Continued, Some(2)));
        assert_eq!(hand(&mut f, seen(1, at + 400_000, None)), (Taken::Fresh, Some(1)));
        // 300 kHz from the neighbour and 500 kHz from the first: the neighbour's next window
        assert_eq!(hand(&mut f, seen(2, at + 100_000, Some(100))), (Taken::Continued, Some(2)));
        // the neighbour has its span of this window; the first takes the next one in reach
        assert_eq!(hand(&mut f, seen(2, at - 100_000, Some(100))), (Taken::Continued, Some(3)));

        for (centre, width, taken) in [
            (at + 500_000, 6_000_000, Taken::Continued),
            (at + 500_001, 6_000_000, Taken::Fresh),
            (at - 500_001, 6_000_000, Taken::Fresh),
            (at, 7_000_000, Taken::Continued),
            (at, 7_000_001, Taken::Fresh),
            (at, 4_999_999, Taken::Fresh),
        ] {
            let mut f = Follower::<4>::new(config()).unwrap();
            hand(&mut f, seen(0, at, None));
            assert_eq!(hand(&mut f, Span { width_hz: width, ..seen(1, centre, Some(100)) }).0, taken, "{centre} {width}");
        }
    }

    #[test]
    fn the_nearest_is_taken_wherever_it_is_held() {
        let at = 5_801_000_000u64;
        let mut f = Follower::<4>::new(config()).unwrap();
        // one span from the first window, in the first place; another from the second, 800 kHz down
        hand(&mut f, seen(0, at + 400_000, None));
        assert_eq!(hand(&mut f, seen(1, at + 400_000, Some(100))), (Taken::Continued, Some(2)));
        assert_eq!(hand(&mut f, seen(1, at - 400_000, None)), (Taken::Fresh, Some(1)));
        // 300 kHz from the first and 500 kHz from the second, both in reach: the first's third window
        assert_eq!(hand(&mut f, seen(2, at + 100_000, Some(100))), (Taken::Continued, Some(3)));
    }

    #[test]
    fn two_spans_of_one_window_are_two_spans_however_short_the_window() {
        let at = 5_801_000_000;
        // a window stated as no longer than a frame ends where it began
        for window_us in [0, 16] {
            let mut f = Follower::<4>::new(config()).unwrap();
            let mut counts = Vec::new();
            for _ in 0..3 {
                let taken = f.span(seen(5, at, Some(100)), window_us, |e| {
                    if let Event::Span(s) = e {
                        counts.push(s.windows);
                    }
                });
                assert_eq!(taken, Taken::Fresh, "{window_us}");
            }
            // each is a span seen once: handing one over again is not another window
            assert_eq!(counts, [1, 1, 1], "{window_us}");
        }
    }

    #[test]
    fn a_span_at_full_scale_fires_neither_rule_from_the_follower() {
        let at = 5_801_000_000;
        for (duty, starts, period_us) in [(100, 0, None), (50, 20, Some(800))] {
            for clipped in [false, true] {
                let mut f = Follower::<2>::new(config()).unwrap();
                let mut fired = 0;
                for window in 0..6 {
                    f.span(Span { clipped, starts, period_us, ..seen(window, at, Some(duty)) }, WINDOW_US, |e| fired += !matches!(e, Event::Span(_)) as u32);
                }
                // four firings from the third window on, or none
                assert_eq!(fired, if clipped { 0 } else { 4 }, "{duty} % on air, at full scale: {clipped}");
            }
        }
    }

    #[test]
    fn a_place_is_free_once_its_span_has_missed_a_window() {
        let (a, b) = (5_796_000_000, 5_806_000_000);
        let mut f = Follower::<1>::new(config()).unwrap();
        assert_eq!(hand(&mut f, seen(0, a, None)), (Taken::Fresh, Some(1)));
        assert_eq!(hand(&mut f, seen(1, a, Some(100))), (Taken::Continued, Some(2)));
        // In window 2 the first has not come, but the window is not over: its place is
        // its own. The other span is reported and not followed.
        assert_eq!(hand(&mut f, seen(2, b, None)), (Taken::NoRoom, Some(1)));
        assert_eq!(hand(&mut f, seen(3, b, None)), (Taken::Fresh, Some(1)));
        assert_eq!(hand(&mut f, seen(4, b, Some(100))), (Taken::Continued, Some(2)));
        // after a restart of the measuring side nothing is held, and its clock may begin again
        f.reset();
        assert_eq!(hand(&mut f, seen(0, a, Some(100))), (Taken::Fresh, Some(1)));
        assert_eq!(Follower::<0>::new(config()).unwrap().span(seen(0, a, None), WINDOW_US, |_| {}), Taken::NoRoom);
    }

    #[test]
    fn the_follower_rules_with_its_own_thresholds() {
        let at = 5_801_000_000;
        // one steady window is enough here, so a span followed from this window fires at once
        let quick = Config { min_windows: 1, medium_windows: 2, ..config() };
        let mut f = Follower::<2>::new(quick).unwrap();
        let mut got = Vec::new();
        assert_eq!(f.span(seen(7, at, Some(95)), WINDOW_US, |e| got.push(e)), Taken::Fresh);
        let first = 7 * WINDOW_US as u64;
        match got[..] {
            [Event::Span(s), Event::Detection(d)] => {
                assert_eq!((s.windows, d.steady_windows, d.duty_pct, d.confidence), (1, 1, 95, Confidence::Low));
                assert_eq!((d.window_start_us, d.first_seen_us, d.centre_hz, d.width_hz, d.level_db10), (first, first, at, 6_000_000, 150));
            }
            ref other => panic!("{other:?}"),
        }
        // 89 % is not steady, and with starts enough and a period it is the second rule's
        got.clear();
        let rhythm = Span { starts: 10, period_us: Some(800), ..seen(8, at, Some(89)) };
        f.span(rhythm, WINDOW_US, |e| got.push(e));
        match got[..] {
            [Event::Span(s), Event::Periodic(p)] => assert_eq!((s.windows, p.periodic_windows, p.period_us, p.starts, p.first_seen_us), (2, 1, 800, 10, first)),
            ref other => panic!("{other:?}"),
        }
        // From one window to the next the period may move by a tenth, or by a frame (16 µs)
        // if that is more; past that the count of windows starts again.
        let rhythm_windows = |f: &mut Follower<2>, window: u64, period_us: u32| {
            let mut fired = None;
            f.span(Span { starts: 10, period_us: Some(period_us), ..seen(window, at, Some(50)) }, WINDOW_US, |e| {
                if let Event::Periodic(p) = e {
                    fired = Some((p.periodic_windows, p.period_us));
                }
            });
            fired
        };
        assert_eq!(rhythm_windows(&mut f, 9, 880), Some((2, 880)));
        assert_eq!(rhythm_windows(&mut f, 10, 968), Some((3, 968)));
        assert_eq!(rhythm_windows(&mut f, 11, 1_065), Some((1, 1_065)));
        assert_eq!(rhythm_windows(&mut f, 12, 100), Some((1, 100)));
        assert_eq!(rhythm_windows(&mut f, 13, 116), Some((2, 116)));
        assert_eq!(rhythm_windows(&mut f, 14, 99), Some((1, 99)));
        // seven starts are not enough to judge a rhythm, and no period is none
        for span in [Span { starts: 7, period_us: Some(800), ..seen(20, at, Some(50)) }, Span { starts: 10, ..seen(21, at, Some(50)) }] {
            got.clear();
            f.span(span, WINDOW_US, |e| got.push(e));
            assert!(matches!(got[..], [Event::Span(_)]), "{got:?}");
        }

        assert_eq!(Follower::<2>::new(Config { frame_us: 0, ..config() }).err(), Some(ConfigError::Geometry));
        assert_eq!(Follower::<2>::new(Config { min_windows: 0, ..config() }).err(), Some(ConfigError::Threshold));
        // the geometry of the spectra is the measuring side's
        assert!(Follower::<2>::new(Config { bin_hz: 0, window_frames: 0, ..config() }).is_ok());
    }

    /// Levels with no noise in them, a window at a time: the floor, and a span of 21 bins
    /// at `level` in the frames `on` says. Gives the spans of every window.
    fn exact(windows: &[(i16, i16)], on: impl Fn(u32) -> bool) -> Vec<Vec<Span>> {
        let cfg = Config::new(FIRST_HZ, BIN_HZ, 800);
        let mut detector = Detector::<BINS, 4>::new(cfg).unwrap();
        let mut n = 0;
        let mut out = Vec::new();
        for (floor, level) in windows {
            let mut spans = Vec::new();
            for k in 0..cfg.window_frames {
                assert_eq!(detector.pending_frames(), k);
                let mut bins = [*floor; BINS];
                if on(n) {
                    bins[100..=120].fill(*level);
                }
                detector.push_frame(n as u64 * 800, &bins, |e| if let Event::Span(s) = e { spans.push(s) }).unwrap();
                n += 1;
            }
            assert_eq!(detector.pending_frames(), 0);
            out.push(spans);
        }
        out
    }

    #[test]
    fn a_bin_is_occupied_from_the_threshold_on() {
        assert_eq!(exact(&[(500, 540)], |_| true)[0].len(), 1);
        assert_eq!(exact(&[(500, 539)], |_| true)[0].len(), 0);
    }

    #[test]
    fn a_floor_that_moves_by_more_than_the_step_leaves_the_time_on_air_unknown() {
        for (moved, duty) in [(30, Some(100)), (31, None), (-30, Some(100)), (-31, None)] {
            let spans = exact(&[(500, 900), (500 + moved, 900 + moved)], |_| true);
            assert_eq!(spans[1][0].duty_pct, duty, "{moved}");
        }
    }

    #[test]
    fn one_silent_frame_is_bridged_and_two_end_a_stay_on_air() {
        let starts = |off: u32| exact(&[(500, 900), (500, 900)], |n| n % 10 >= off)[1][0].starts;
        assert_eq!((starts(1), starts(2)), (1, 50));
    }

    #[test]
    fn the_thresholds_go_to_their_last_value_and_no_further() {
        let c = Config::new(FIRST_HZ, BIN_HZ, 800);
        let whole = Config { min_duty_pct: 100, ..c };
        for (good, bad) in [
            (Config { mean_threshold_db10: 0, ..c }, Config { mean_threshold_db10: -1, ..c }),
            (Config { peak_threshold_db10: 0, ..c }, Config { peak_threshold_db10: -1, ..c }),
            (Config { floor_step_db10: 0, ..c }, Config { floor_step_db10: -1, ..c }),
            (whole, Config { min_duty_pct: 101, ..c }),
            (Config { periodic_min_duty_pct: 90, ..c }, Config { periodic_min_duty_pct: 91, ..c }),
            (Config { period_tolerance_pct: 100, ..c }, Config { period_tolerance_pct: 101, ..c }),
            (Config { regular_pct: 100, ..c }, Config { regular_pct: 101, ..c }),
            (Config { min_starts: 3, ..c }, Config { min_starts: 2, ..c }),
            (Config { min_width_hz: c.max_width_hz, ..c }, Config { min_width_hz: c.max_width_hz + 1, ..c }),
            (Config { min_windows: 1, ..c }, Config { min_windows: 0, ..c }),
            (Config { medium_windows: 3, ..c }, Config { medium_windows: 2, ..c }),
        ] {
            assert!(thresholds_ok(&good), "{good:?}");
            assert!(!thresholds_ok(&bad), "{bad:?}");
        }
    }

    #[test]
    fn a_period_is_the_median_where_four_intervals_in_five_agree() {
        let cfg = Config::new(FIRST_HZ, BIN_HZ, 800);
        let period = |intervals: &[u16]| {
            let mut t = Track::EMPTY;
            t.intervals[..intervals.len()].copy_from_slice(intervals);
            t.kept = intervals.len() as _;
            t.period(&cfg)
        };
        assert_eq!((period(&[]), period(&[50]), period(&[50, 50])), (None, None, Some(50)));
        assert_eq!((period(&[MIN_PERIOD_FRAMES; 3]), period(&[MIN_PERIOD_FRAMES - 1; 3])), (Some(MIN_PERIOD_FRAMES), None));
        // a tenth of 50 is 5
        assert_eq!((period(&[50, 50, 50, 55, 90]), period(&[50, 50, 50, 56, 90])), (Some(50), None));
        assert_eq!([250, 50, 19, 9].map(|p| tolerance(p, &cfg)), [25, 5, 1, 1]);
    }

    #[test]
    fn a_plan_names_what_is_as_wide_as_its_channels_and_near_enough_to_one() {
        const PLANS: &[Plan] = &[Plan { name: "made up", channels_hz: &[5_800_000_000, 5_820_000_000], min_width_hz: 2_000_000, max_width_hz: 9_000_000 }];
        let cfg = Config { plans: PLANS, ..Config::new(FIRST_HZ, BIN_HZ, 800) };
        let channel = |centre, width| plan_of(&cfg, centre, width).map(|m| m.channel);
        for (width, named) in [(1_999_999, None), (2_000_000, Some(1)), (9_000_000, Some(1)), (9_000_001, None)] {
            assert_eq!(channel(5_820_000_000, width), named, "{width}");
        }
        assert_eq!((channel(5_821_000_000, 5_000_000), channel(5_821_000_001, 5_000_000)), (Some(1), None));
        assert_eq!((channel(5_799_000_000, 5_000_000), channel(5_798_999_999, 5_000_000)), (Some(0), None));
    }

    #[test]
    fn the_second_rule_counts_between_the_two_limits_of_time_on_air_only() {
        let cfg = Config { min_windows: 1, ..Config::new(FIRST_HZ, BIN_HZ, 800) };
        let judged = |duty: u8, width_hz: u32| {
            let mut span = Span { window_start_us: 0, centre_hz: 5_800_000_000, width_hz, level_db10: 200, duty_pct: Some(duty), clipped: false, windows: 1, starts: 20, period_us: Some(16_000) };
            let mut row = Row::new(0);
            let fired = row.take(&cfg, &mut span, None);
            (row.steady_windows, row.periodic_windows, fired.is_some())
        };
        assert_eq!([9, 10, 89, 90, 100].map(|d| judged(d, 5_000_000)), [(0, 0, false), (0, 1, true), (0, 1, true), (1, 0, true), (1, 0, true)]);
        assert_eq!((judged(100, cfg.max_width_hz).2, judged(100, cfg.max_width_hz + 1).2), (true, false));
    }
}
