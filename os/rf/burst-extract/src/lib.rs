// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # burst-extract
//!
//! The Layer-3 detectors work on a list of bursts — when each one arrived and at what
//! frequency. A radio does not produce that; at best it produces a spectrum several
//! thousand times a second. This crate is the step between: it reads power spectra one
//! frame at a time and reports each burst of energy it sees, by energy detection alone.
//!
//! ```text
//! antenna → sampling and FFT → power spectra → burst-extract → burst list → detectors
//!           (radio hardware; `iq-spectrum`     (this crate)
//!            models the FFT in software)
//! ```
//!
//! It measures **that** something transmitted, when, where in the band and for how long.
//! It demodulates nothing and never looks at what a transmission carries.
//!
//! ## How it works
//!
//! - **Noise floor.** Each frequency bin keeps a slow running average of its own level.
//!   Bins that are above the threshold do not feed the average, so a burst does not raise
//!   its own floor; they raise it by a small fixed step instead, so that a transmitter
//!   which never stops is eventually treated as background.
//! - **A rise of the whole band**, if asked for ([`Config::band_rise_db10`]). A spark, a switching supply or a motor is heard at every
//!   frequency at once. A frame in which three quarters of the bins stand well above where
//!   they usually do says nothing about any one of them, so it is passed over: no burst
//!   begins, ends or is measured in it. Where the bins usually stand is followed slowly, so
//!   a rise that stays is taken for usual before long.
//! - **Detection.** A bin is active when it is more than the threshold above its floor.
//! - **What is beside a bin**, if asked for ([`Config::narrow_hz`]). While something wide is on
//!   air every bin under it is active, and a narrow transmission on top of it is part of one
//!   wide segment. Held against the mean level on both sides as well, a bin is active only if
//!   it stands out there: the narrow one is seen and the wide one is not.
//! - **Grouping.** Active bins next to each other in one frame form a segment. A segment
//!   continues an open burst when it lies within that burst's frequency span (widened by
//!   a margin, so a signal that sweeps or wraps inside its channel stays one burst);
//!   otherwise it opens a new one. A burst's span widens only for a short time after it
//!   starts (1 ms by default); after that a segment inside the span or its margin still
//!   belongs to it, but no longer widens it. Without that, whatever stays on air spreads:
//!   each noise spike near its edge widens it a little, the next spike is measured from
//!   the new edge, and in time it covers the band and takes every burst for part of
//!   itself. A burst closes when it is missing for more frames than the allowed gap.
//!   A lone frame followed by a gap is taken for a noise spike and not for the start of
//!   the burst that follows it.
//! - **Report.** A closed burst is reported with its start time, its centre frequency
//!   (the centroid of the energy above the floor), duration and occupied width. A burst
//!   seen in too few frames is discarded as noise; one that lasts too long is counted as
//!   a continuous carrier and not reported.
//!
//! ## Limits
//!
//! - **Every test frame is synthetic**: a flat or exponentially distributed noise floor
//!   with rectangular signals added. Real receivers have spurs, gain steps, sloping
//!   filters and impulsive noise. Twelve published recordings, each of one drone alone on
//!   air, were read by hand (the README of `capture-replay`); links several megahertz
//!   wide came out in pieces there at the default margin. One of a band in use was read the
//!   same way: noise that lifts the whole band came out as bursts.
//! - **Time resolution is one frame.** A burst's start is the time of the first frame it
//!   was seen in, so it can be up to one frame early or late. A noise spike in the frame
//!   directly before a burst is absorbed into it and makes the start one frame earlier
//!   still. The detectors compare times to a tolerance of 100 to 150 µs, so the frame
//!   period has to be well under that.
//! - **The thresholds are starting points, not measured operating points.** No
//!   false-alarm rate or detection rate is claimed.
//! - **With [`Config::narrow_hz`] a wide transmission is not a burst**, or is one or two at its
//!   edges. Something narrow is not seen within its own width of a wide one's edge unless it
//!   stands over the wide one, and never when it is weaker than what it lies under.
//! - **A transmission as wide as the spectra is a rise of the whole band.** It is passed
//!   over until it has lasted long enough to be usual, and so is whatever else is on air
//!   while it is. A rise that reaches fewer than three quarters of the bins is not seen as
//!   one. Under [`BAND_RISE_BINS`] bins none is.
//! - Two transmissions that overlap in time within the merge margin are one burst. So a
//!   burst within the margin of a continuous carrier is taken for part of it and not
//!   seen, and one that falls under the carrier cannot be seen by energy at all.
//! - A signal that takes longer than the settling time to show its full width, and whose
//!   width is more than the margin, is reported as more than one burst.
//! - **A frame's time is taken as stated.** Frames are counted, not timed, to say when a
//!   burst has ended; the times say when it began and how long it lasted. A frame stamped
//!   earlier than the first frame of a burst it belongs to counts as no time gone by, so
//!   a clock that steps back shortens the burst it steps back in and stops nothing.
//! - Bursts are reported when they end, so not in order of start time; [`Window`] keeps
//!   them in time order for the detectors.
//! - At most [`MAX_OPEN`] bursts are tracked at once; further ones are counted and lost.
//!
//! `no_std`, no heap, integer arithmetic only.

pub use elrs_detector::Burst;

/// Bursts tracked at the same time.
pub const MAX_OPEN: usize = 16;
/// Frames used to learn the noise floor before anything is detected.
pub const WARMUP_FRAMES: u32 = 32;
/// The fewest bins for which [`Config::band_rise_db10`] is applied. With fewer, where a
/// quarter of them stand wanders by more than that from noise alone.
pub const BAND_RISE_BINS: usize = 256;
/// A value of [`Config::band_rise_db10`] that was tried on a published recording of a band
/// in use (the README of `capture-replay`). [`Config::new`] does not set it.
pub const BAND_RISE_DB10: i16 = 15;
/// While the floors are being learned, where the bins usually stand is followed this much
/// faster, in the units of `usual_q`.
const LEARNING_STEP: i32 = 32;
/// The floor average moves one sixteenth of the way to each new value.
const FLOOR_SHIFT: u32 = 4;

/// What the extractor needs to know about the spectra and how to judge them.
///
/// Levels are in tenths of a decibel (`db10`), on any fixed reference.
#[derive(Debug, Clone, Copy)]
pub struct Config {
    /// Centre frequency of bin 0, Hz.
    pub first_bin_hz: u64,
    /// Spacing between bin centres, Hz.
    pub bin_hz: u32,
    /// Time between frames, microseconds.
    pub frame_us: u32,
    /// A bin is active when it is this far above its floor, tenths of a dB.
    pub threshold_db10: i16,
    /// A burst must be seen in at least this many frames.
    pub min_frames: u16,
    /// A burst must be seen for at least this long, microseconds: the frames it was
    /// seen in times the frame period. Zero sets no shortest time. Unlike
    /// [`min_frames`](Config::min_frames) it means the same at every frame period; both
    /// apply.
    pub min_duration_us: u32,
    /// A burst may be missing for this many frames in a row before it closes.
    pub max_gap_frames: u8,
    /// A segment within this distance of an open burst's span belongs to it, Hz.
    pub merge_hz: u32,
    /// A burst's span stops widening this long after its first frame, microseconds.
    pub settle_us: u32,
    /// Anything longer than this is a continuous carrier, not a burst, microseconds.
    pub max_duration_us: u32,
    /// An active bin's floor rises by 0.1 dB once every this many frames (0 = never).
    pub floor_rise_frames: u16,
    /// A frame in which at least three quarters of the bins stand this far above where
    /// three quarters of them usually do, tenths of a dB, is passed over: nothing begins,
    /// ends or is measured in it. 0, as [`Config::new`] sets it: no frame is. Applied from [`BAND_RISE_BINS`] bins on.
    pub band_rise_db10: i16,
    /// The widest signal looked for when each bin is also held against the bins on either
    /// side of it, Hz. A bin is then active only if it is over the threshold above its
    /// floor and above the mean level on both sides, so a narrow transmission is seen on
    /// top of a wide one and the wide one is not seen at all. 0, as [`Config::new`] sets
    /// it: a bin is held against its floor alone.
    pub narrow_hz: u32,
}

impl Config {
    /// The spectrum geometry with default thresholds.
    pub const fn new(first_bin_hz: u64, bin_hz: u32, frame_us: u32) -> Self {
        Config {
            first_bin_hz,
            bin_hz,
            frame_us,
            threshold_db10: 120,
            min_frames: 3,
            min_duration_us: 0,
            max_gap_frames: 1,
            merge_hz: 500_000,
            settle_us: 1_000,
            max_duration_us: 60_000,
            floor_rise_frames: 32,
            band_rise_db10: 0,
            narrow_hz: 0,
        }
    }
}

/// One burst of energy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extracted {
    /// Time of the first frame it was seen in, microseconds.
    pub t_us: u64,
    /// Centroid of the energy above the floor, Hz.
    pub freq_hz: u64,
    /// From the first frame to the end of the last, microseconds.
    pub duration_us: u32,
    /// Width of the bins it touched, Hz.
    pub bandwidth_hz: u32,
    /// Highest level above the floor, tenths of a dB.
    pub peak_db10: i16,
    /// Frames it was seen in.
    pub frames: u32,
}

impl Extracted {
    /// The part the detectors use.
    pub const fn burst(&self) -> Burst {
        Burst { t_us: self.t_us, freq_hz: self.freq_hz }
    }
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Frames read.
    pub frames: u64,
    /// Bursts reported.
    pub bursts: u32,
    /// Discarded: seen in fewer than [`Config::min_frames`] frames, or for less than
    /// [`Config::min_duration_us`].
    pub too_short: u32,
    /// Not reported: longer than [`Config::max_duration_us`].
    pub carriers: u32,
    /// Lost: more than [`MAX_OPEN`] at once.
    pub dropped: u32,
    /// Frames passed over because the whole band rose, see [`Config::band_rise_db10`].
    /// They are among [`Stats::frames`].
    pub passed_over: u64,
}

/// Why a frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The frame does not have the extractor's number of bins.
    WrongLength,
}

#[derive(Clone, Copy)]
struct Open {
    start_us: u64,
    last_us: u64,
    lo: u16,
    hi: u16,
    frames: u32,
    gap: u8,
    seen: bool,
    carrier: bool,
    peak: i16,
    /// Sum of the excess over the floor, and of excess times bin index.
    weight: u64,
    weighted_bin: u64,
}

/// The mean level on either side of a bin, kept while going through a frame bin by bin.
///
/// On each side `reach` bins are left out next to the bin, and the `reach` after those are
/// averaged, or as many of them as the frame has. A side with fewer than half of them says
/// nothing. `reach` is at least 1.
struct Sides {
    reach: usize,
    below: (i32, usize),
    above: (i32, usize),
}

impl Sides {
    /// For the first bin of `bins`.
    fn new(reach: usize, bins: &[i16]) -> Self {
        let first = bins.iter().skip(reach + 1).take(reach);
        Sides { reach, below: (0, 0), above: first.fold((0, 0), |(sum, n), &b| (sum + b as i32, n + 1)) }
    }

    /// The higher of the two means, tenths of a dB; `None` if neither side says anything.
    fn level(&self) -> Option<i32> {
        let mean = |(sum, n): (i32, usize)| (2 * n >= self.reach).then(|| sum.div_euclid(n as i32));
        mean(self.below).max(mean(self.above))
    }

    /// Go on from bin `i` to the next.
    fn step(&mut self, i: usize, bins: &[i16]) {
        let r = self.reach;
        let mut put = |side: bool, at: Option<usize>, sign: i32| {
            let Some(&level) = at.and_then(|at| bins.get(at)) else { return };
            let (sum, n) = if side { &mut self.above } else { &mut self.below };
            *sum += sign * level as i32;
            *n = n.wrapping_add_signed(sign as isize);
        };
        put(false, i.checked_sub(r), 1);
        put(false, i.checked_sub(2 * r), -1);
        put(true, Some(i + r + 1), -1);
        put(true, Some(i + 2 * r + 1), 1);
    }
}

/// Tells the frames in which the whole band rose at once.
///
/// It is given each frame's levels, every one against a reference of the caller's that
/// does not follow single frames (its own floor, or one floor for the band), and follows
/// the level that three quarters of them usually reach. Only counts are taken: no level is
/// sorted or kept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BandRise {
    /// The level three quarters of the bins usually reach, in sixteenths of a tenth of a dB.
    usual_q: i32,
    /// Frames learned from, up to [`WARMUP_FRAMES`].
    learned: u32,
}

impl BandRise {
    /// Read one frame: whether at least three quarters of its bins stand `rise_db10` or
    /// more above where three quarters of them usually do. Never for a `rise_db10` of 0 or
    /// less, for fewer than [`BAND_RISE_BINS`] bins, or in the first [`WARMUP_FRAMES`]
    /// frames.
    pub fn rose(&mut self, rise_db10: i16, levels: impl ExactSizeIterator<Item = i32>) -> bool {
        let bins = levels.len();
        if rise_db10 <= 0 || bins < BAND_RISE_BINS {
            return false;
        }
        let usual = self.usual_q >> FLOOR_SHIFT;
        let (mut reach, mut pass, mut risen) = (0usize, 0usize, 0usize);
        for level in levels {
            let above = level - usual;
            reach += (above >= 0) as usize;
            pass += (above > 0) as usize;
            risen += (above >= rise_db10 as i32) as usize;
        }
        // one small step a frame, whatever the distance: a frame far off counts for no
        // more than one a little off, and a rise that stays is usual before long
        let most = bins - bins / 4;
        let learning = self.learned < WARMUP_FRAMES;
        self.learned += learning as u32;
        let step = if learning { LEARNING_STEP } else { 1 };
        if pass >= most {
            self.usual_q += step;
        } else if reach < most {
            self.usual_q -= step;
        }
        !learning && risen >= most
    }
}

/// A burst extractor over spectra of `N` bins.
pub struct Extractor<const N: usize> {
    cfg: Config,
    /// Per-bin floor, in sixteenths of a tenth of a dB.
    floor_q: [i32; N],
    /// Where the bins usually stand together, each against its own floor.
    band: BandRise,
    open: [Option<Open>; MAX_OPEN],
    stats: Stats,
}

impl<const N: usize> Extractor<N> {
    /// `None` if the geometry is unusable (no bins, more than 65535 bins, zero bin
    /// spacing or zero frame period).
    pub fn new(cfg: Config) -> Option<Self> {
        if N == 0 || N > u16::MAX as usize || cfg.bin_hz == 0 || cfg.frame_us == 0 {
            return None;
        }
        Some(Extractor { cfg, floor_q: [0; N], band: BandRise::default(), open: [None; MAX_OPEN], stats: Stats::default() })
    }

    /// Running counts since the extractor was made.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The learned floor of bin `i`, tenths of a dB.
    pub fn floor_db10(&self, i: usize) -> Option<i16> {
        self.floor_q.get(i).map(|q| (q >> FLOOR_SHIFT) as i16)
    }

    /// The mean of the learned floors across the band, tenths of a dB.
    pub fn floor_mean_db10(&self) -> i16 {
        let sum: i64 = self.floor_q.iter().map(|q| (q >> FLOOR_SHIFT) as i64).sum();
        sum.div_euclid(N as i64) as i16
    }

    /// The configuration the extractor was made with.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Read one frame taken at `t_us`: `bins[i]` is the level of bin `i` in tenths of a
    /// dB. `sink` is called for every burst that ends with this frame.
    pub fn push(&mut self, t_us: u64, bins: &[i16], mut sink: impl FnMut(Extracted)) -> Result<(), FrameError> {
        if bins.len() != N {
            return Err(FrameError::WrongLength);
        }
        if self.stats.frames == 0 {
            for (q, &x) in self.floor_q.iter_mut().zip(bins) {
                *q = (x as i32) << FLOOR_SHIFT;
            }
        }
        let warming = self.stats.frames < WARMUP_FRAMES as u64;
        self.stats.frames += 1;
        let floors = &self.floor_q;
        if self.band.rose(self.cfg.band_rise_db10, bins.iter().zip(floors).map(|(&x, q)| x as i32 - (q >> FLOOR_SHIFT))) {
            self.stats.passed_over += 1;
            return Ok(());
        }
        let rise = self.cfg.floor_rise_frames != 0 && self.stats.frames.is_multiple_of(self.cfg.floor_rise_frames as u64);
        let threshold = self.cfg.threshold_db10 as i32;
        let merge_bins = (self.cfg.merge_hz / self.cfg.bin_hz) as usize;
        for o in self.open.iter_mut().flatten() {
            o.seen = false;
        }

        // at least one bin, and no more than there are, so no sum below can run over
        let reach = ((self.cfg.narrow_hz / self.cfg.bin_hz) as usize).clamp(1, N);
        let mut sides = (self.cfg.narrow_hz > 0).then(|| Sides::new(reach, bins));
        // the run of active bins gone into: its first bin, peak, weight, weight times bin
        let mut run: Option<(usize, i32, u64, u64)> = None;
        for i in 0..N {
            let excess = bins[i] as i32 - (self.floor_q[i] >> FLOOR_SHIFT);
            // what it stands above everything it is held against
            let mut clear = excess;
            if let Some(s) = sides.as_mut() {
                clear = s.level().map_or(excess, |beside| excess.min(bins[i] as i32 - beside));
                s.step(i, bins);
            }
            if warming || excess < threshold {
                self.floor_q[i] += excess; // the running average
            } else if rise {
                self.floor_q[i] += 1 << FLOOR_SHIFT;
            }
            if warming || clear < threshold {
                if let Some((first, peak, weight, weighted_bin)) = run.take() {
                    self.segment(t_us, first, i - 1, peak, weight, weighted_bin, merge_bins);
                }
                continue;
            }
            let (_, peak, weight, weighted_bin) = run.get_or_insert((i, 0, 0, 0));
            *peak = core::cmp::max(*peak, excess);
            *weight += clear as u64;
            *weighted_bin += clear as u64 * i as u64;
        }
        if let Some((first, peak, weight, weighted_bin)) = run {
            self.segment(t_us, first, N - 1, peak, weight, weighted_bin, merge_bins);
        }

        for slot in self.open.iter_mut() {
            let Some(o) = slot else { continue };
            if o.seen {
                continue;
            }
            o.gap += 1;
            if o.gap > self.cfg.max_gap_frames {
                let done = *o;
                *slot = None;
                Self::close(&self.cfg, &mut self.stats, &done, &mut sink);
            }
        }
        Ok(())
    }

    /// Close every burst still open, as at the end of a capture.
    pub fn flush(&mut self, mut sink: impl FnMut(Extracted)) {
        for slot in self.open.iter_mut() {
            if let Some(done) = slot.take() {
                Self::close(&self.cfg, &mut self.stats, &done, &mut sink);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn segment(&mut self, t_us: u64, first: usize, last: usize, peak: i32, weight: u64, weighted_bin: u64, merge_bins: usize) {
        let peak = core::cmp::min(peak, i16::MAX as i32) as i16;
        let joins = |o: &Open| first <= o.hi as usize + merge_bins && last + merge_bins >= o.lo as usize;
        if let Some(o) = self.open.iter_mut().flatten().find(|o| joins(o)) {
            if !o.seen && o.frames == 1 && o.gap > 0 {
                // one frame, then nothing, then this: the lone frame was a noise spike,
                // not the start of the burst. Start again here.
                *o = Open {
                    start_us: t_us,
                    last_us: t_us,
                    lo: first as u16,
                    hi: last as u16,
                    frames: 1,
                    gap: 0,
                    seen: true,
                    carrier: false,
                    peak,
                    weight,
                    weighted_bin,
                };
                return;
            }
            if !o.seen {
                o.seen = true;
                o.frames += 1;
                o.gap = 0;
                o.last_us = t_us;
            }
            if t_us.saturating_sub(o.start_us) < self.cfg.settle_us as u64 {
                o.lo = core::cmp::min(o.lo, first as u16);
                o.hi = core::cmp::max(o.hi, last as u16);
            }
            o.peak = core::cmp::max(o.peak, peak);
            o.weight += weight;
            o.weighted_bin += weighted_bin;
            if t_us.saturating_sub(o.start_us).saturating_add(self.cfg.frame_us as u64) > self.cfg.max_duration_us as u64 {
                o.carrier = true;
            }
            return;
        }
        let fresh = Open {
            start_us: t_us,
            last_us: t_us,
            lo: first as u16,
            hi: last as u16,
            frames: 1,
            gap: 0,
            seen: true,
            carrier: false,
            peak,
            weight,
            weighted_bin,
        };
        match self.open.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some(fresh),
            None => self.stats.dropped += 1,
        }
    }

    fn close(cfg: &Config, stats: &mut Stats, o: &Open, sink: &mut impl FnMut(Extracted)) {
        if o.carrier {
            stats.carriers += 1;
            return;
        }
        if o.frames < cfg.min_frames as u32 || (o.frames as u64) * (cfg.frame_us as u64) < cfg.min_duration_us as u64 {
            stats.too_short += 1;
            return;
        }
        // centroid, in Hz above bin 0; the middle of the span if the weights are empty
        let mid = (o.lo as u128 + o.hi as u128) * cfg.bin_hz as u128 / 2;
        let offset = (o.weighted_bin as u128 * cfg.bin_hz as u128).checked_div(o.weight as u128).unwrap_or(mid);
        stats.bursts += 1;
        sink(Extracted {
            t_us: o.start_us,
            freq_hz: cfg.first_bin_hz + offset as u64,
            duration_us: core::cmp::min(o.last_us.saturating_sub(o.start_us).saturating_add(cfg.frame_us as u64), u32::MAX as u64) as u32,
            bandwidth_hz: (o.hi - o.lo + 1) as u32 * cfg.bin_hz,
            peak_db10: o.peak,
            frames: o.frames,
        });
    }
}

/// Convert a linear power reading to tenths of a decibel: `100 * log10(p)`, to within
/// one tenth. `0` is treated as `1` (0 dB). No floating point.
pub fn power_to_db10(p: u32) -> i16 {
    if p <= 1 {
        return 0;
    }
    let whole = 31 - p.leading_zeros(); // integer part of log2(p)
    let mut m = (p as u64) << (31 - whole); // p / 2^whole, in [1, 2), 31 fractional bits
    let mut frac = 0u64; // ten fractional bits of log2(p), one squaring each
    for _ in 0..10 {
        m = (m * m) >> 31;
        frac <<= 1;
        if m >= 1 << 32 {
            m >>= 1;
            frac |= 1;
        }
    }
    let log2_q10 = ((whole as u64) << 10) | frac;
    // 100 * log10(p) = 30.103 * log2(p)
    ((log2_q10 * 30_103 + (500 << 10)) / (1_000 << 10)) as i16
}

/// The most recent `M` bursts, kept in time order for the detectors, each with how wide
/// it was measured to be where that is known.
#[derive(Debug, Clone)]
pub struct Window<const M: usize> {
    buf: [Burst; M],
    /// The bandwidth of each burst, Hz, in step with `buf`; 0 where it is not known.
    width: [u32; M],
    len: usize,
    dropped: u32,
}

impl<const M: usize> Default for Window<M> {
    fn default() -> Self {
        Window { buf: [Burst { t_us: 0, freq_hz: 0 }; M], width: [0; M], len: 0, dropped: 0 }
    }
}

impl<const M: usize> Window<M> {
    /// Add a burst whose width is not known. See [`push_wide`](Self::push_wide).
    pub fn push(&mut self, b: Burst) {
        self.push_wide(b, 0)
    }

    /// Add a burst in its place by time, with its bandwidth in Hz (0: not known). When
    /// the window is full the oldest burst is dropped to make room; a burst older than
    /// everything in a full window is not kept.
    pub fn push_wide(&mut self, b: Burst, width_hz: u32) {
        if M == 0 {
            self.dropped += 1;
            return;
        }
        if self.len == M {
            self.dropped += 1;
            if b.t_us <= self.buf[0].t_us {
                return;
            }
            self.buf.copy_within(1.., 0);
            self.width.copy_within(1.., 0);
            self.len -= 1;
        }
        let mut i = self.len;
        while i > 0 && self.buf[i - 1].t_us > b.t_us {
            self.buf[i] = self.buf[i - 1];
            self.width[i] = self.width[i - 1];
            i -= 1;
        }
        self.buf[i] = b;
        self.width[i] = width_hz;
        self.len += 1;
    }

    /// The bandwidth of each burst held, Hz, in the order of [`as_slice`](Self::as_slice);
    /// 0 where it is not known.
    pub fn widths(&self) -> &[u32] {
        &self.width[..self.len]
    }

    /// The bursts held, oldest first.
    pub fn as_slice(&self) -> &[Burst] {
        &self.buf[..self.len]
    }

    /// How many bursts are held.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether nothing is held.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether the next burst would push the oldest one out.
    pub fn is_full(&self) -> bool {
        self.len == M
    }

    /// Bursts that did not fit.
    pub fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Forget everything held.
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINS: usize = 64;
    /// 100 kHz bins from 2400 MHz, a frame every 50 µs.
    fn cfg() -> Config {
        Config::new(2_400_000_000, 100_000, 50)
    }
    const FLOOR: i16 = 300;

    /// Run `frames` frames; `level(frame, bin)` gives each bin's level.
    fn run(ex: &mut Extractor<BINS>, frames: u64, level: impl Fn(u64, usize) -> i16) -> Vec<Extracted> {
        let mut out = Vec::new();
        for f in 0..frames {
            let mut bins = [0i16; BINS];
            for (i, b) in bins.iter_mut().enumerate() {
                *b = level(f, i);
            }
            ex.push(f * 50, &bins, |e| out.push(e)).unwrap();
        }
        ex.flush(|e| out.push(e));
        out
    }

    #[test]
    fn a_burst_is_reported_with_its_time_frequency_and_length() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        // 20 dB above the floor in bins 20..=27, frames 100..130
        let got = run(&mut ex, 200, |f, i| if (100..130).contains(&f) && (20..=27).contains(&i) { FLOOR + 200 } else { FLOOR });
        assert_eq!(
            got,
            [Extracted { t_us: 5_000, freq_hz: 2_402_350_000, duration_us: 1_500, bandwidth_hz: 800_000, peak_db10: 200, frames: 30 }]
        );
        assert_eq!(got[0].burst(), Burst { t_us: 5_000, freq_hz: 2_402_350_000 });
        assert_eq!(ex.stats(), Stats { frames: 200, bursts: 1, ..Stats::default() });
    }

    #[test]
    fn two_bursts_at_once_on_different_frequencies_are_two_bursts() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        let got = run(&mut ex, 200, |f, i| {
            let a = (100..120).contains(&f) && (5..=8).contains(&i);
            let b = (110..140).contains(&f) && (40..=43).contains(&i);
            if a || b { FLOOR + 200 } else { FLOOR }
        });
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].t_us, got[0].freq_hz, got[0].duration_us), (5_000, 2_400_650_000, 1_000));
        assert_eq!((got[1].t_us, got[1].freq_hz, got[1].duration_us), (5_500, 2_404_150_000, 1_500));
    }

    #[test]
    fn a_frame_stamped_earlier_than_its_burst_began_stops_nothing() {
        // the burst of the first test, thirty frames long, with the clock set back 10 ms
        // after its tenth frame; and the same at the end of the time counter
        for from in [0, u64::MAX - 20_000] {
            let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
            let mut got = Vec::new();
            for f in 0..200u64 {
                let lit = (100..130).contains(&f);
                let mut bins = [FLOOR; BINS];
                bins[20..=27].iter_mut().for_each(|b| *b += if lit { 200 } else { 0 });
                let t_us = if f < 110 { from.saturating_add(f * 50) } else { from.saturating_add(f * 50).saturating_sub(10_000) };
                ex.push(t_us, &bins, |e| got.push(e)).unwrap();
            }
            ex.flush(|e| got.push(e));
            // one burst, begun when it began; its last frame is stamped before its first,
            // so no time is counted between them and it is one frame long
            assert_eq!(got.len(), 1, "from {from}");
            assert_eq!((got[0].t_us, got[0].duration_us, got[0].frames, got[0].bandwidth_hz), (from.saturating_add(5_000), 50, 30, 800_000));
            assert_eq!(ex.stats(), Stats { frames: 200, bursts: 1, ..Stats::default() });
        }
        // every frame at the very end of the counter: the times no longer tell frames apart
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        let mut got = Vec::new();
        for f in 0..200u64 {
            let mut bins = [FLOOR; BINS];
            bins[20] += if (100..130).contains(&f) { 200 } else { 0 };
            ex.push(u64::MAX, &bins, |e| got.push(e)).unwrap();
        }
        assert_eq!(got.iter().map(|e| (e.t_us, e.duration_us, e.frames)).collect::<Vec<_>>(), [(u64::MAX, 50, 30)]);
    }

    #[test]
    fn the_mean_floor_is_rounded_down_on_either_side_of_the_reference() {
        // every other bin a tenth of a dB lower: the mean is half a tenth under `base`
        for base in [300i16, 1, 0, -1, -100, -1_000] {
            let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
            run(&mut ex, 200, |_, i| base - (i % 2) as i16);
            assert_eq!((ex.floor_db10(0), ex.floor_db10(1), ex.floor_mean_db10()), (Some(base), Some(base - 1), base - 1), "base {base}");
        }
    }

    #[test]
    fn a_blip_shorter_than_the_minimum_is_discarded() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        let got = run(&mut ex, 200, |f, i| if (100..102).contains(&f) && i == 30 { FLOOR + 200 } else { FLOOR });
        assert!(got.is_empty());
        assert_eq!(ex.stats().too_short, 1);
    }

    #[test]
    fn the_shortest_burst_in_time_is_the_same_at_every_frame_period() {
        // One transmission of `on_us` on bin 30, read at a frame every `frame_us`:
        // (bursts reported, their durations, discarded as too short).
        let seen = |frame_us: u32, on_us: u64, min_duration_us: u32| {
            let cfg = Config { min_duration_us, ..Config::new(2_400_000_000, 100_000, frame_us) };
            let mut ex = Extractor::<BINS>::new(cfg).unwrap();
            let mut out = Vec::new();
            let (from, frames_on) = (200u64, on_us / frame_us as u64);
            for f in 0..from + frames_on + 20 {
                let mut bins = [FLOOR; BINS];
                if (from..from + frames_on).contains(&f) {
                    bins[30] = FLOOR + 200;
                }
                ex.push(f * frame_us as u64, &bins, |e| out.push(e)).unwrap();
            }
            ex.flush(|e| out.push(e));
            (out.iter().map(|e| e.duration_us).collect::<Vec<_>>(), ex.stats().too_short)
        };
        // No shortest time unless the caller sets one: three frames, as before
        let default = Config::new(2_400_000_000, 100_000, 16);
        assert_eq!((default.min_frames, default.min_duration_us), (3, 0));
        assert_eq!(seen(16, 48, 0), Extractor::<BINS>::new(default).map(|_| (vec![48], 0)).unwrap());
        // Counted in frames alone, three frames are 48 µs at one period and 384 µs at
        // another: a transmission of 128 µs is kept at 16 µs and 32 µs frames and not at 64.
        assert_eq!([16, 32, 64].map(|frame| seen(frame, 128, 0)), [(vec![128], 0), (vec![128], 0), (vec![], 1)]);
        // With a shortest time of 192 µs it is discarded at each, and one of 256 µs is kept at each
        for frame in [16, 32, 64] {
            assert_eq!((seen(frame, 128, 192), seen(frame, 256, 192)), ((vec![], 1), (vec![256], 0)), "a frame every {frame} µs");
        }
        // exactly the shortest time is enough, one frame less is not
        assert_eq!((seen(16, 192, 192), seen(16, 176, 192)), ((vec![192], 0), (vec![], 1)));
        // and the count of frames still applies: 256 µs in two frames of 128 µs is too few
        assert_eq!((seen(128, 256, 192), seen(128, 384, 192)), ((vec![], 1), (vec![384], 0)));
        // a time no frame count can reach at the counter's end is still only a comparison
        assert_eq!(seen(16, 256, u32::MAX), (vec![], 1));
    }

    #[test]
    fn nothing_is_detected_while_the_floor_is_being_learned() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        let got = run(&mut ex, WARMUP_FRAMES as u64, |f, i| if f >= 10 && i == 30 { FLOOR + 200 } else { FLOOR });
        assert!(got.is_empty());
        assert_eq!(ex.stats().too_short + ex.stats().bursts, 0);
    }

    #[test]
    fn a_short_gap_does_not_split_a_burst_and_a_long_one_does() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        // one frame missing at 110; three missing at 130..133
        let got = run(&mut ex, 200, |f, i| {
            let on = (100..150).contains(&f) && f != 110 && !(130..133).contains(&f);
            if on && (20..=23).contains(&i) { FLOOR + 200 } else { FLOOR }
        });
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].t_us, got[0].duration_us, got[0].frames), (5_000, 1_500, 29));
        assert_eq!((got[1].t_us, got[1].duration_us, got[1].frames), (6_650, 850, 17));
    }

    #[test]
    fn a_noise_spike_just_before_a_burst_does_not_move_its_start() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        // a spike at frame 98, nothing at 99, the burst from 100
        let got = run(&mut ex, 200, |f, i| {
            let spike = f == 98 && i == 22;
            let burst = (100..130).contains(&f) && (20..=27).contains(&i);
            if spike || burst { FLOOR + 200 } else { FLOOR }
        });
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].t_us, got[0].duration_us, got[0].frames, got[0].freq_hz), (5_000, 1_500, 30, 2_402_350_000));
    }

    #[test]
    fn a_tone_sweeping_and_wrapping_inside_its_channel_is_one_burst() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        // a single active bin that walks up through bins 20..=27 and wraps, like a chirp
        let got = run(&mut ex, 200, |f, i| if (100..148).contains(&f) && i == 20 + ((f - 100) % 8) as usize { FLOOR + 200 } else { FLOOR });
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].freq_hz, got[0].bandwidth_hz, got[0].frames), (2_402_350_000, 800_000, 48));
    }

    #[test]
    fn a_transmitter_that_never_stops_is_a_carrier_not_a_burst() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        let got = run(&mut ex, 6_000, |f, i| if f >= 100 && i == 30 { FLOOR + 200 } else { FLOOR });
        assert!(got.is_empty());
        assert_eq!((ex.stats().carriers, ex.stats().bursts), (1, 0));
        // and its bin's floor has risen until it is no longer above the threshold
        assert_eq!(ex.floor_mean_db10(), FLOOR + (ex.floor_db10(30).unwrap() - FLOOR) / BINS as i16);
        let floor = ex.floor_db10(30).unwrap();
        assert!(floor > FLOOR + 200 - 120, "floor {floor}");
        assert_eq!(ex.floor_db10(31), Some(FLOOR));
    }

    #[test]
    fn a_carrier_does_not_spread_over_the_band_and_swallow_the_bursts_beside_it() {
        // A carrier in bins 4 to 9 that never stops. Every tenth frame, a one-frame spike
        // lands just beyond the last one, walking away from the carrier: each is within
        // the merge margin of the one before, as noise spikes near an edge are over time.
        // Then a 12-frame burst in bins 50 to 51, every 100 frames: 4 MHz from the carrier.
        let spike_bin = |f: u64| 12 + ((f - 100) / 10) as usize * 3;
        let level = |f: u64, i: usize| {
            let carrier = f >= 40 && (4..10).contains(&i);
            let spike = (100..230).contains(&f) && f.is_multiple_of(10) && i == spike_bin(f);
            let burst = f >= 300 && f % 100 < 12 && (50..52).contains(&i);
            if carrier || spike || burst { FLOOR + 200 } else { FLOOR }
        };
        assert_eq!(spike_bin(220), 48, "the last spike is within the margin of the bursts");
        let mut ex = Extractor::<BINS>::new(Config { floor_rise_frames: 0, ..cfg() }).unwrap();
        let out = run(&mut ex, 2_000, level);
        assert_eq!(out.len(), 17, "the bursts at frames 300 to 1900: {out:?}");
        for (k, b) in out.iter().enumerate() {
            assert_eq!((b.t_us, b.frames, b.bandwidth_hz), ((300 + k as u64 * 100) * 50, 12, 200_000));
            assert_eq!(b.freq_hz, 2_400_000_000 + 50 * 100_000 + 50_000);
        }
        // the spikes were each one frame, and the carrier is still one carrier
        let stats = ex.stats();
        assert_eq!((stats.carriers, stats.dropped), (1, 0));
        assert!(stats.too_short >= 10, "the spikes beyond the carrier's margin: {}", stats.too_short);
    }

    #[test]
    fn a_burst_does_not_raise_its_own_floor() {
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        run(&mut ex, 200, |f, i| if (100..130).contains(&f) && i == 30 { FLOOR + 200 } else { FLOOR });
        assert_eq!(ex.floor_db10(30), Some(FLOOR));
    }

    #[test]
    fn more_bursts_at_once_than_there_are_slots_are_counted_as_lost() {
        let mut ex = Extractor::<256>::new(Config { merge_hz: 0, ..cfg() }).unwrap();
        let mut out = Vec::new();
        for f in 0..200u64 {
            let mut bins = [FLOOR; 256];
            if (100..110).contains(&f) {
                for k in 0..20 {
                    bins[k * 10 + 5] = FLOOR + 200; // twenty at once
                }
            }
            ex.push(f * 50, &bins, |e| out.push(e)).unwrap();
        }
        assert_eq!(out.len(), MAX_OPEN);
        assert_eq!(ex.stats().dropped, 4 * 10, "four too many, in each of ten frames");
    }

    #[test]
    fn bad_geometry_and_wrong_frame_lengths_are_refused() {
        assert!(Extractor::<BINS>::new(Config { bin_hz: 0, ..cfg() }).is_none());
        assert!(Extractor::<BINS>::new(Config { frame_us: 0, ..cfg() }).is_none());
        assert!(Extractor::<0>::new(cfg()).is_none());
        let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
        assert_eq!(ex.push(0, &[0; 10], |_| {}), Err(FrameError::WrongLength));
        assert_eq!(ex.stats().frames, 0);
    }

    #[test]
    fn power_to_db10_matches_the_logarithm_to_a_tenth_of_a_db() {
        assert_eq!((power_to_db10(0), power_to_db10(1), power_to_db10(10), power_to_db10(1_000_000)), (0, 0, 100, 600));
        let mut worst = 0f64;
        let mut p = 1u64;
        while p <= u32::MAX as u64 {
            for q in [p, p + p / 3, p + p / 2 + 1] {
                let q = q.min(u32::MAX as u64) as u32;
                let want = 100.0 * (q as f64).log10();
                worst = worst.max((power_to_db10(q) as f64 - want).abs());
            }
            p = p * 17 / 16 + 1;
        }
        assert!(worst <= 1.0, "worst error {worst} tenths of a dB");
        assert_eq!(power_to_db10(u32::MAX), 963);
    }

    #[test]
    fn the_window_keeps_bursts_in_time_order_and_drops_the_oldest_when_full() {
        let mut w = Window::<4>::default();
        for t in [30u64, 10, 20] {
            w.push(Burst { t_us: t, freq_hz: t });
        }
        assert_eq!(w.as_slice().iter().map(|b| b.t_us).collect::<Vec<_>>(), [10, 20, 30]);
        w.push(Burst { t_us: 25, freq_hz: 0 });
        w.push(Burst { t_us: 40, freq_hz: 0 }); // full: 10 goes
        assert_eq!(w.as_slice().iter().map(|b| b.t_us).collect::<Vec<_>>(), [20, 25, 30, 40]);
        w.push(Burst { t_us: 5, freq_hz: 0 }); // older than everything held: not kept
        assert_eq!(w.as_slice().iter().map(|b| b.t_us).collect::<Vec<_>>(), [20, 25, 30, 40]);
        assert_eq!(w.dropped(), 2);
        assert!(w.is_full() && w.len() == 4);
        w.clear();
        assert!(w.as_slice().is_empty() && w.is_empty() && !w.is_full());
    }

    #[test]
    fn each_bursts_width_stays_with_it_whatever_the_order_and_whoever_makes_room() {
        let mut w = Window::<4>::default();
        // out of order, and one whose width is not known
        w.push_wide(Burst { t_us: 30, freq_hz: 0 }, 300);
        w.push_wide(Burst { t_us: 10, freq_hz: 0 }, 100);
        w.push(Burst { t_us: 20, freq_hz: 0 });
        let held = |w: &Window<4>| w.as_slice().iter().map(|b| b.t_us).zip(w.widths().iter().copied()).collect::<Vec<_>>();
        assert_eq!(held(&w), [(10, 100), (20, 0), (30, 300)]);
        w.push_wide(Burst { t_us: 25, freq_hz: 0 }, 250);
        w.push_wide(Burst { t_us: 40, freq_hz: 0 }, 400); // full: the burst at 10 goes, and its width with it
        assert_eq!(held(&w), [(20, 0), (25, 250), (30, 300), (40, 400)]);
        w.push_wide(Burst { t_us: 22, freq_hz: 0 }, 220); // 20 goes; 22 takes its place by time
        assert_eq!(held(&w), [(22, 220), (25, 250), (30, 300), (40, 400)]);
        w.push_wide(Burst { t_us: 5, freq_hz: 0 }, 50); // not kept
        assert_eq!(held(&w), [(22, 220), (25, 250), (30, 300), (40, 400)]);
        w.clear();
        assert!(w.widths().is_empty());
        w.push_wide(Burst { t_us: 1, freq_hz: 0 }, 7);
        assert_eq!(held(&w), [(1, 7)]);
    }

    #[test]
    fn a_burst_may_begin_with_the_first_frame_after_the_floor_is_learned_and_at_the_threshold() {
        let first = WARMUP_FRAMES as u64;
        let begins = |level: i16| {
            let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
            run(&mut ex, first + 50, |f, i| if (first..first + 10).contains(&f) && (20..=27).contains(&i) { FLOOR + level } else { FLOOR })
                .iter()
                .map(|e| (e.t_us, e.frames))
                .collect::<Vec<_>>()
        };
        assert_eq!(begins(cfg().threshold_db10), [(first * 50, 10)]);
        assert_eq!(begins(cfg().threshold_db10 - 1), []);
    }

    #[test]
    fn a_burst_widens_until_it_has_settled_and_not_after() {
        // four bins, and eight from some frame on; it settles in 1 ms, twenty frames
        for (wide_from, bins) in [(119, 8), (120, 4)] {
            let mut ex = Extractor::<BINS>::new(cfg()).unwrap();
            let got = run(&mut ex, 200, |f, i| {
                let last = if f >= wide_from { 27 } else { 23 };
                if (100..140).contains(&f) && (20..=last).contains(&i) { FLOOR + 200 } else { FLOOR }
            });
            assert_eq!(got.iter().map(|e| e.bandwidth_hz).collect::<Vec<_>>(), [bins * 100_000], "{wide_from}");
        }
    }

    #[test]
    fn a_burst_exactly_as_long_as_the_longest_is_no_carrier() {
        for (frames, bursts, carriers) in [(20, 1, 0), (21, 0, 1), (22, 0, 1)] {
            let mut ex = Extractor::<BINS>::new(Config { max_duration_us: 1_000, ..cfg() }).unwrap();
            run(&mut ex, 200, |f, i| if (100..100 + frames).contains(&f) && (20..=23).contains(&i) { FLOOR + 200 } else { FLOOR });
            assert_eq!((ex.stats().bursts, ex.stats().carriers), (bursts, carriers), "{frames} frames");
        }
    }

    #[test]
    fn a_burst_with_no_energy_over_the_floor_is_at_the_middle_of_its_span() {
        let open = Open { start_us: 0, last_us: 100, lo: 3, hi: 6, frames: 3, gap: 0, seen: true, carrier: false, peak: 0, weight: 0, weighted_bin: 0 };
        let mut got = Vec::new();
        Extractor::<BINS>::close(&cfg(), &mut Stats::default(), &open, &mut |e| got.push(e));
        assert_eq!(got[0].freq_hz, 2_400_450_000);
    }

    #[test]
    fn of_two_bursts_at_one_time_the_first_to_come_is_first_and_no_room_keeps_none() {
        let mut w = Window::<4>::default();
        for width_hz in [1, 2, 3] {
            w.push_wide(Burst { t_us: 10, freq_hz: 0 }, width_hz);
        }
        assert_eq!((w.widths(), w.is_empty()), (&[1, 2, 3][..], false));
        let mut none = Window::<0>::default();
        for dropped in 1..3 {
            none.push(Burst { t_us: 10, freq_hz: 0 });
            assert_eq!((none.dropped(), none.len()), (dropped, 0));
        }
    }

    const WIDE: usize = BAND_RISE_BINS;
    fn passing_over() -> Config {
        Config { band_rise_db10: BAND_RISE_DB10, ..cfg() }
    }
    /// `frames` frames of `WIDE` bins: what came out, and the extractor.
    fn run_wide(c: Config, frames: u64, level: impl Fn(u64, usize) -> i16) -> (Vec<Extracted>, Extractor<WIDE>) {
        let mut ex = Extractor::<WIDE>::new(c).unwrap();
        let mut out = Vec::new();
        for f in 0..frames {
            let bins: [i16; WIDE] = core::array::from_fn(|i| level(f, i));
            ex.push(f * 50, &bins, |e| out.push(e)).unwrap();
        }
        ex.flush(|e| out.push(e));
        (out, ex)
    }

    #[test]
    fn what_stands_out_while_the_whole_band_rises_is_no_burst() {
        // four frames in every hundred the band rises by 6 dB, and somewhere else each
        // time by 20: what made the hop rule fire on a real band
        let level = |f: u64, i: usize| match f % 100 < 4 && f >= 100 {
            true if i as u64 / 8 == f / 100 * 7 % 32 => FLOOR + 200,
            true => FLOOR + 60,
            false => FLOOR,
        };
        let (got, ex) = run_wide(passing_over(), 1_000, level);
        assert_eq!((got.len(), ex.stats().passed_over, ex.stats().frames, ex.stats().too_short), (0, 36, 1_000, 0));
        let (got, ex) = run_wide(cfg(), 1_000, level);
        assert_eq!((got.len(), ex.stats().passed_over), (9, 0));
    }

    #[test]
    fn a_burst_lasts_through_a_rise_of_the_whole_band() {
        // the rise is longer than a burst may be missing for
        let burst = |f: u64, i: usize| (100..130).contains(&f) && (20..=27).contains(&i);
        let (got, ex) = run_wide(passing_over(), 200, |f, i| FLOOR + 200 * burst(f, i) as i16 + 60 * (110..115).contains(&f) as i16);
        assert_eq!(got, [Extracted { t_us: 5_000, freq_hz: 2_402_350_000, duration_us: 1_500, bandwidth_hz: 800_000, peak_db10: 200, frames: 25 }]);
        // and the rise is in no bin's floor
        assert_eq!((ex.stats().passed_over, ex.floor_db10(0), ex.floor_db10(23)), (5, Some(FLOOR), Some(FLOOR)));
    }

    #[test]
    fn three_quarters_of_the_bins_have_to_rise_and_by_as_much_as_was_set() {
        let passed = |bins: usize, by: i16| run_wide(passing_over(), 200, |f, i| if f == 100 && i < bins { FLOOR + by } else { FLOOR }).1.stats().passed_over;
        assert_eq!((passed(192, 15), passed(191, 15), passed(256, 14)), (1, 0, 0));
        // not while the floors are being learned, and from the first frame after
        let at = |rise: u64| run_wide(passing_over(), 200, |f, _| if f == rise { FLOOR + 60 } else { FLOOR }).1.stats().passed_over;
        assert_eq!((at(WARMUP_FRAMES as u64 - 1), at(WARMUP_FRAMES as u64)), (0, 1));
    }

    #[test]
    fn the_rise_is_from_where_the_bins_usually_stand() {
        // noise is not even: here a quarter of the bins, others in every frame, are 6 dB
        // under the rest, so three quarters stand 1.5 dB over floors that are averages
        let noise = |f: u64, i: usize| if (f as usize + i).is_multiple_of(4) { FLOOR - 60 } else { FLOOR };
        let passed = |by: i16| run_wide(passing_over(), 400, |f, i| noise(f, i) + if f == 300 { by } else { 0 }).1.stats().passed_over;
        assert_eq!((passed(0), passed(10), passed(20)), (0, 0, 1));
        // the same upside down: three quarters stand under their floors
        let noise = |f: u64, i: usize| if (f as usize + i).is_multiple_of(2) { FLOOR - 60 } else { FLOOR };
        let passed = |by: i16| run_wide(passing_over(), 400, |f, i| noise(f, i) + if f == 300 { by } else { 0 }).1.stats().passed_over;
        assert_eq!((passed(0), passed(10), passed(20)), (0, 0, 1));
    }

    #[test]
    fn a_rise_that_stays_is_usual_before_long() {
        // a sixteenth of a tenth of a dB a frame: 26 tenths until 40 is less than 15 over
        let (_, ex) = run_wide(passing_over(), 2_000, |f, _| if f >= 100 { FLOOR + 40 } else { FLOOR });
        assert_eq!(ex.stats().passed_over, 26 * 16);
        // and what begins after that is seen
        let (got, _) = run_wide(passing_over(), 2_000, |f, i| FLOOR + if f >= 100 { 40 } else { 0 } + if (1_500..1_530).contains(&f) && (20..=27).contains(&i) { 200 } else { 0 });
        assert_eq!(got.iter().map(|e| (e.t_us, e.frames)).collect::<Vec<_>>(), [(75_000, 30)]);
    }

    #[test]
    fn under_the_fewest_bins_no_frame_is_passed_over() {
        let mut ex = Extractor::<BINS>::new(passing_over()).unwrap();
        run(&mut ex, 200, |f, _| if f == 100 { FLOOR + 60 } else { FLOOR });
        assert_eq!(ex.stats().passed_over, 0);
    }

    #[test]
    fn where_the_bins_usually_stand_is_held_to_a_tenth_of_a_decibel() {
        // exactly three quarters of the bins at `at`, the rest far under it
        for at in [30, -30] {
            let frame = |by: i32| (0..WIDE).map(move |i| by + if i < WIDE * 3 / 4 { at } else { at - 120 });
            let mut band = BandRise::default();
            for _ in 0..1_000 {
                assert!(!band.rose(BAND_RISE_DB10, frame(0)));
            }
            // in each of two frames that follow one another, so it does not swing about it
            for _ in 0..2 {
                let now = |by: i32| { let mut b = band; b.rose(BAND_RISE_DB10, frame(by)) };
                assert_eq!((now(14), now(15)), (false, true), "{at}");
                band.rose(BAND_RISE_DB10, frame(0));
            }
        }
    }

    #[test]
    fn the_level_beside_a_bin_is_the_higher_of_the_two_means() {
        // against the plain reading of what it says, at every bin and many reaches
        let mut x = 9u32;
        let bins: [i16; 40] = core::array::from_fn(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 16) as i16 / 40
        });
        for reach in [1usize, 2, 3, 7, 13, 20, 39, 40] {
            let mut sides = Sides::new(reach, &bins);
            for i in 0..bins.len() {
                let mean = |far: &dyn Fn(usize) -> bool| {
                    let side: Vec<i32> = (0..bins.len()).filter(|j| far(*j)).map(|j| bins[j] as i32).collect();
                    (2 * side.len() >= reach).then(|| (side.iter().sum::<i32>() as f64 / side.len() as f64).floor() as i32)
                };
                let below = mean(&|j| j + reach < i && j + 2 * reach >= i);
                let above = mean(&|j| j > i + reach && j <= i + 2 * reach);
                assert_eq!(sides.level(), below.max(above), "bin {i}, reach {reach}");
                sides.step(i, &bins);
            }
        }
    }

    /// Looks for signals up to 1 MHz wide, ten bins.
    fn narrow() -> Config {
        Config { narrow_hz: 1_000_000, ..cfg() }
    }

    #[test]
    fn a_narrow_burst_is_seen_on_top_of_a_wide_one() {
        // 8 MHz 30 dB over the floor for 50 ms, and 400 kHz 20 dB over that for 1.5 ms of it
        let wide = |f: u64, i: usize| (100..1_100).contains(&f) && (80..160).contains(&i);
        let small = |f: u64, i: usize| (300..330).contains(&f) && (120..124).contains(&i);
        let level = |f: u64, i: usize| FLOOR + 300 * wide(f, i) as i16 + 200 * small(f, i) as i16;
        let (got, ex) = run_wide(narrow(), 1_200, level);
        assert_eq!(got, [Extracted { t_us: 15_000, freq_hz: 2_412_150_000, duration_us: 1_500, bandwidth_hz: 400_000, peak_db10: 494, frames: 30 }]);
        // (50 dB, less the 0.1 dB in 32 frames the floor has risen under the wide one)
        // against the floor alone it is part of the wide one
        let (got, before) = run_wide(cfg(), 1_200, level);
        assert_eq!(got.iter().map(|e| (e.t_us, e.bandwidth_hz)).collect::<Vec<_>>(), [(5_000, 8_000_000)]);
        // and what is learned of the floors is the same
        assert_eq!((0..WIDE).map(|i| ex.floor_db10(i)).collect::<Vec<_>>(), (0..WIDE).map(|i| before.floor_db10(i)).collect::<Vec<_>>());
    }

    #[test]
    fn a_burst_has_to_stand_the_threshold_over_what_is_beside_it() {
        let seen = |over: i16| {
            let level = |f: u64, i: usize| FLOOR + 300 * (100..200).contains(&f) as i16 + over * ((120..130).contains(&f) && (120..124).contains(&i)) as i16;
            run_wide(narrow(), 300, level).0.len()
        };
        assert_eq!((seen(narrow().threshold_db10), seen(narrow().threshold_db10 - 1)), (1, 0));
    }

    #[test]
    fn a_narrow_burst_at_either_end_of_the_spectra_is_held_against_one_side() {
        for first in [0, WIDE - 4] {
            let level = |f: u64, i: usize| if (100..130).contains(&f) && (first..first + 4).contains(&i) { FLOOR + 200 } else { FLOOR };
            let (got, _) = run_wide(narrow(), 200, level);
            assert_eq!(got.iter().map(|e| (e.t_us, e.freq_hz, e.bandwidth_hz)).collect::<Vec<_>>(), [(5_000, 2_400_150_000 + first as u64 * 100_000, 400_000)]);
        }
    }

    #[test]
    fn less_than_a_bin_is_one_bin_and_more_than_the_spectra_is_no_comparison() {
        let burst = |bins: usize| move |f: u64, i: usize| if (100..130).contains(&f) && (100..100 + bins).contains(&i) { FLOOR + 200 } else { FLOOR };
        let seen = |narrow_hz: u32, bins: usize| run_wide(Config { narrow_hz, ..cfg() }, 200, burst(bins)).0.iter().map(|e| e.bandwidth_hz).collect::<Vec<_>>();
        assert_eq!((seen(1, 1), seen(1, 30)), (vec![100_000], vec![]));
        assert_eq!(seen(u32::MAX, 30), [3_000_000]);
    }
}
