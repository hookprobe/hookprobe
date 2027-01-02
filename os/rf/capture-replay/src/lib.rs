// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # capture-replay
//!
//! A recording of complex baseband samples, through the whole Layer-3 chain.
//!
//! ```text
//! bytes of a recording → samples → iq-spectrum → spectrum-ingest → events
//!        (this crate)                                              a report, a score
//! ```
//!
//! Everything in this workspace has been tested on inputs made here. The first input not
//! made here will be a recording: a receiver's samples written to a file. This crate is
//! the way such a file gets in. It reads the bytes, runs the same stages the tests run,
//! hands on the same events, and counts two things on the way:
//!
//! - a [`Report`]: what the samples themselves show (how many, their mean, their power,
//!   how many sit at full scale) and what the pipeline made of them, as counts;
//! - a [`score::Score`]: the firings held against what the person who made the recording
//!   says was on air, and when.
//!
//! ## What it is, and is not
//!
//! - **A tool for the bench, on a host.** The library is `no_std` and reads bytes it is
//!   handed; the example beside it opens a file. The kernel calls none of it.
//! - **No recording has been through it.** Every capture in its tests is made by the
//!   tests. It proves that bytes in a stated format reach the pipeline unchanged and
//!   that the counts are right. It says nothing about any receiver or any transmitter.
//! - **Nothing is read from the file but samples.** No header and no metadata file. The
//!   format, the sample rate, the tuned frequency and the time of the first sample are
//!   what the caller states, and a wrong statement gives wrong frequencies and times
//!   with nothing to show it.
//! - **A count is a count.** The report and the score hold numbers of windows and
//!   firings. A rate from one recording is that recording's, with that receiver, that
//!   antenna and that distance.
//! - **It measures, and corrects only when told to.** A receiver's DC offset, its I/Q
//!   imbalance and its clipping are reported and left in the samples. A [`Correction`]
//!   worked out from one run's report ([`Report::correction`]) can be given to a second
//!   run over the same recording, which takes the offset and the imbalance out before
//!   the transform. Clipping cannot be undone.
//! - **It reads energy.** Like the stages it drives, it demodulates nothing and never
//!   looks at what a transmission carries. The one exception is apart, in
//!   [`broadcasts`]: the positions ships, aircraft and drones send for others to hear.

pub mod broadcasts;
#[cfg(test)]
#[path = "../../dji-droneid-signal/tests/support/mod.rs"]
mod droneid_air;
pub mod score;

use iq_spectrum::Spectrum;
pub use iq_spectrum::Window;
use rf_evidence::Source;
use spectrum_ingest::{Event, Ingest};

/// How a recording holds one complex sample: I first, then Q.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Two unsigned bytes. 128 is taken as zero.
    U8,
    /// Two signed bytes.
    I8,
    /// Two signed 16-bit integers, low byte first.
    I16Le,
    /// Two 32-bit binary floating-point numbers, low byte first, with full scale at 1.0.
    /// Each is multiplied by 32,768, cut toward zero and held to the 16-bit range; a
    /// value that is not a number is read as zero and counted.
    F32Le,
}

impl Format {
    /// Bytes in one complex sample.
    pub const fn sample_bytes(self) -> usize {
        match self {
            Format::U8 | Format::I8 => 2,
            Format::I16Le => 4,
            Format::F32Le => 8,
        }
    }

    /// The largest value a component can have once read.
    pub const fn full_scale(self) -> i16 {
        match self {
            Format::U8 | Format::I8 => 127,
            Format::I16Le | Format::F32Le => i16::MAX,
        }
    }

    /// `u8`, `i8`, `i16le` or `f32le`.
    pub fn from_name(name: &str) -> Option<Format> {
        match name {
            "u8" => Some(Format::U8),
            "i8" => Some(Format::I8),
            "i16le" => Some(Format::I16Le),
            "f32le" => Some(Format::F32Le),
            _ => None,
        }
    }

    /// One sample from its bytes, and how many of its components were not a number.
    fn sample(self, raw: &[u8]) -> ([i16; 2], u64) {
        let half = raw.len() / 2;
        let ((i, i_ok), (q, q_ok)) = (self.component(&raw[..half]), self.component(&raw[half..]));
        ([i, q], !i_ok as u64 + !q_ok as u64)
    }

    /// One component from its bytes, and whether it was a number.
    fn component(self, raw: &[u8]) -> (i16, bool) {
        match self {
            Format::U8 => (raw[0] as i16 - 128, true),
            Format::I8 => (raw[0] as i8 as i16, true),
            Format::I16Le => (i16::from_le_bytes([raw[0], raw[1]]), true),
            Format::F32Le => match float_to_i16(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])) {
                Some(v) => (v, true),
                None => (0, false),
            },
        }
    }
}

/// A 32-bit binary floating-point number, given as its bits, times 32,768, cut toward
/// zero and held to the 16-bit range. `None` if it is not a number. Integer arithmetic
/// only: the sign, the exponent and the fraction are taken apart by hand.
fn float_to_i16(bits: u32) -> Option<i16> {
    let negative = bits >> 31 != 0;
    let exponent = ((bits >> 23) & 0xFF) as i32;
    let fraction = (bits & 0x7F_FFFF) as u64;
    if exponent == 0xFF && fraction != 0 {
        return None;
    }
    // The value is `m × 2^e`. (A number too small to carry the leading one, exponent 0,
    // is read a little wrong here and is far below one count either way.)
    let (m, e) = (fraction | 1 << 23, exponent - 150);
    // times 2^15; `m` has 24 bits, so a shift of 16 or more is already past the range
    let shift = e + 15;
    let magnitude = if exponent == 0xFF || shift >= 16 {
        u64::MAX
    } else if shift >= 0 {
        m << shift
    } else if shift > -64 {
        m >> -shift
    } else {
        0
    };
    Some(if negative { -(magnitude.min(32_768) as i32) as i16 } else { magnitude.min(32_767) as i16 })
}

/// What the person who made the recording states about it. None of it can be checked
/// against the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capture {
    pub format: Format,
    /// The frequency the receiver was tuned to, Hz.
    pub centre_hz: u64,
    /// Complex samples per second.
    pub sample_rate_hz: u32,
    /// The time of the first sample, microseconds, on whatever clock the times in the
    /// events are wanted on. 0 gives times from the start of the recording.
    pub start_us: u64,
}

/// How a recording is to be run.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub capture: Capture,
    /// Samples from the start of one frame to the start of the next, `1..=N`.
    pub hop: usize,
    pub window: Window,
    /// The pipeline's settings. Its three geometry fields (first bin, bin spacing, frame
    /// period) are overwritten from the capture, so they cannot disagree with it.
    pub pipeline: spectrum_ingest::Config,
    /// What to take out of every sample before it is transformed. `None`, which
    /// [`Settings::new`] and [`Settings::framed`] give, leaves the samples as they are.
    pub correction: Option<Correction>,
}

/// One part in this many: the unit of [`Correction::leak_q16`] and [`Correction::gain_q16`].
pub const ONE_Q16: u32 = 1 << 16;
/// A correction is stated only while Q's gain against I is between an eighth and eight,
/// and no more of I than twice I itself is in Q. Past that a branch is not unequal, it
/// is broken, and what would come out is the other branch twice.
const GAIN_RANGE_Q16: core::ops::RangeInclusive<u128> = (ONE_Q16 as u128 / 8)..=(ONE_Q16 as u128 * 8);
const MOST_LEAK_Q16: i128 = 2 * ONE_Q16 as i128;

/// What is taken out of every sample before it is transformed: each branch's offset,
/// the part of Q that is a copy of I, and the difference in gain between the two.
///
/// `i' = i − offset`, `q' = (q − offset − leak × i') × gain`, each rounded to the nearest
/// count and held to 16 bits. I is the reference: it is moved and never scaled.
///
/// A receiver whose two branches differ in gain, or are not a quarter turn apart, shows
/// everything on air a second time, mirrored about the tuned frequency. With the right
/// figures the mirror image goes. The figures [`Report::correction`] gives are right
/// under a condition it cannot check: see there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Correction {
    /// Taken off I and off Q, thousandths of a count.
    pub dc_milli: (i64, i64),
    /// How much of I is in Q, in parts of [`ONE_Q16`]; negative when it is there turned over.
    pub leak_q16: i32,
    /// What Q is multiplied by after that, in parts of [`ONE_Q16`].
    pub gain_q16: u32,
}

impl Correction {
    /// Changes nothing: every sample comes out as it went in.
    pub const NONE: Correction = Correction { dc_milli: (0, 0), leak_q16: 0, gain_q16: ONE_Q16 };

    /// One sample corrected, and whether a value did not fit in 16 bits and was held at
    /// the edge.
    pub fn apply(&self, i: i16, q: i16) -> ([i16; 2], bool) {
        const ONE: i128 = ONE_Q16 as i128;
        // in parts of a count
        let i_part = i as i128 * ONE - self.dc_milli.0 as i128 * ONE / 1_000;
        let q_part = q as i128 * ONE - self.dc_milli.1 as i128 * ONE / 1_000;
        let q_part = (q_part - self.leak_q16 as i128 * i_part / ONE) * self.gain_q16 as i128 / ONE;
        let whole = |part: i128| (part + ONE / 2).div_euclid(ONE);
        let (i_out, q_out) = (whole(i_part), whole(q_part));
        let held = |v: i128| v.clamp(i16::MIN as i128, i16::MAX as i128) as i16;
        ([held(i_out), held(q_out)], held(i_out) as i128 != i_out || held(q_out) as i128 != q_out)
    }
}

/// The shortest burst the extractor's own default keeps at a frame every 64 µs: three
/// frames. Set as a time, so that it is the same at every sample rate.
const SHORTEST_BURST_US: u32 = 192;

impl Settings {
    /// Frames of `N` samples used once each, a Hann window, and the pipeline's defaults
    /// with one change. The extractor's default asks for a burst to be seen in three
    /// frames, which was chosen for frames of 64 µs. Here the frame period follows from
    /// the sample rate, so the number of frames is set to cover the same 192 µs, and
    /// never fewer than three.
    ///
    /// `sensor_id` is the sensor the events are attributed to. The clock uncertainty is
    /// left at zero: a recording's times are as good as the stated start, which is the
    /// caller's to bound.
    pub fn new<const N: usize>(capture: Capture, sensor_id: u32) -> Result<Settings, Error> {
        Settings::framed::<N>(capture, sensor_id, N, Window::Hann)
    }

    /// The same with another hop and window: `hop = N / 2` overlaps frames by half.
    pub fn framed<const N: usize>(capture: Capture, sensor_id: u32, hop: usize, window: Window) -> Result<Settings, Error> {
        let spectrum = spectrum_of::<N>(&capture, hop, window)?;
        let mut extractor = spectrum.extractor_config();
        extractor.min_duration_us = SHORTEST_BURST_US;
        Ok(Settings { capture, hop, window, pipeline: spectrum_ingest::Config::new(extractor, sensor_id, 0), correction: None })
    }
}

fn spectrum_of<const N: usize>(capture: &Capture, hop: usize, window: Window) -> Result<Spectrum<N>, Error> {
    let cfg = iq_spectrum::Config { centre_hz: capture.centre_hz, sample_rate_hz: capture.sample_rate_hz, hop, window, start_us: capture.start_us };
    Spectrum::new(cfg).map_err(Error::Spectrum)
}

/// Why a recording could not be set up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The frame length, the hop, the sample rate or the tuned frequency cannot work.
    Spectrum(iq_spectrum::ConfigError),
    /// The pipeline refused its settings.
    Pipeline,
}

/// The six sources an evidence record can name, as places in a table.
pub const SOURCES: usize = 6;

/// The place of `source` in a table of [`SOURCES`] counts.
pub const fn slot(source: Source) -> usize {
    match source {
        Source::RemoteId => 0,
        Source::DjiDroneId => 1,
        Source::ElrsSignature => 2,
        Source::UnknownHopper => 3,
        Source::SteadyEmitter => 4,
        Source::PeriodicEmitter => 5,
    }
}

/// What a recording's samples show, and what the pipeline made of them. Counts and sums;
/// the methods turn the sums into the figures a bench sheet asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Report {
    /// Whole complex samples read.
    pub samples: u64,
    /// Bytes at the end that did not make a whole sample. Set by [`Replay::finish`].
    pub trailing_bytes: u8,
    /// Components that were not a number (floating-point formats only), read as zero.
    pub not_numbers: u64,
    /// Samples with I or Q at the format's largest or smallest value: the receiver, or
    /// the conversion, ran out of range there.
    pub at_full_scale: u64,
    /// Sums of I and of Q, for the mean.
    pub sum_i: i64,
    pub sum_q: i64,
    /// Sums of I² and of Q², for the power.
    pub sum_i2: u128,
    pub sum_q2: u128,
    /// Sum of I × Q: what the two branches have in common.
    pub sum_iq: i128,
    /// What a component can be at most, from the format.
    pub full_scale: i16,
    /// Samples a [`Correction`] moved out of 16 bits, held at the edge. The sums above
    /// are of the samples as they were read, before any correction.
    pub corrected_held: u64,

    /// Frames the pipeline took.
    pub frames: u64,
    /// Frames it refused. Not expected: the frames are made here.
    pub frames_refused: u64,
    /// Windows reported.
    pub windows: u32,
    /// Of those, the ones shorter than the configured length: the last one of a
    /// recording, and any that ended early because the list of bursts was full.
    pub short_windows: u32,
    pub bursts: u64,
    /// Bursts that fitted no group.
    pub unassigned: u64,
    /// Bursts not shown to the rules for their width.
    pub set_aside: u64,
    pub too_short: u64,
    /// Frames in which the whole band rose, and in which no burst was looked for; set when
    /// the recording ends.
    pub passed_over: u64,
    pub carriers: u64,
    pub lost: u64,
    /// The lowest and highest mean noise floor any window reported, tenths of a decibel
    /// on the spectrum's own arbitrary reference.
    pub floor_db10: Option<(i16, i16)>,
    /// Rule firings by source; see [`slot`].
    pub firings: [u32; SOURCES],
    /// Occupied spans the steady path measured.
    pub spans: u32,
    /// Of those, the ones that lie over the tuned frequency, where a receiver's own DC
    /// offset shows. Whether one is the receiver's or an emitter's cannot be told here.
    pub spans_at_centre: u32,
    /// Steady and periodic firings on a span over the tuned frequency.
    pub firings_at_centre: u32,
    pub reception_degraded: u32,
    pub reception_restored: u32,
}

/// `100 × log10(x)`: tenths of a decibel if `x` is a power. The extractor's conversion,
/// for sums too large for its 32 bits. Good to a tenth of a decibel, so the figures
/// below, each a difference of two or three of these, are good to two or three tenths.
fn db10(x: u128) -> i32 {
    let extra = (128 - x.leading_zeros()).saturating_sub(32);
    burst_extract::power_to_db10((x >> extra) as u32) as i32 + (extra as i32 * 30_103 + 500) / 1_000
}

impl Report {
    /// How often `source` fired.
    pub fn fired(&self, source: Source) -> u32 {
        self.firings[slot(source)]
    }

    /// The mean of I and of Q, thousandths of a count: the receiver's DC offset, if the
    /// recording is long against anything on air at the tuned frequency.
    pub fn dc_milli(&self) -> Option<(i64, i64)> {
        let n = self.samples as i128;
        (n > 0).then(|| ((self.sum_i as i128 * 1_000 / n) as i64, (self.sum_q as i128 * 1_000 / n) as i64))
    }

    /// Mean power of the samples against a constant tone at full scale, tenths of a
    /// decibel. `None` with no samples or nothing but zeros.
    pub fn level_dbfs10(&self) -> Option<i32> {
        let power = self.sum_i2 + self.sum_q2;
        let full = self.full_scale as u128 * self.full_scale as u128;
        (self.samples > 0 && power > 0 && full > 0).then(|| db10(power) - db10(self.samples as u128) - db10(full))
    }

    /// The power in I against the power in Q, each about its own mean, tenths of a
    /// decibel: 0 for a receiver whose two branches have the same gain, if what was on
    /// air favoured neither.
    pub fn i_over_q_db10(&self) -> Option<i32> {
        let n = self.samples as u128;
        let about_mean = |sum2: u128, sum: i64| n.checked_mul(sum2).map(|s| s.saturating_sub(sum.unsigned_abs() as u128 * sum.unsigned_abs() as u128));
        match (about_mean(self.sum_i2, self.sum_i), about_mean(self.sum_q2, self.sum_q)) {
            (Some(i), Some(q)) if i > 0 && q > 0 => Some(db10(i) - db10(q)),
            _ => None,
        }
    }

    /// The correction that makes the two branches of this recording alike: each one's
    /// mean taken off, what Q has in common with I taken out of Q, and Q brought to I's
    /// power. For a second run over the same recording ([`Settings::correction`]).
    ///
    /// **It is right only if what was on air favoured neither branch and was not the
    /// same in both.** Something on air on one side of the tuned frequency is so:
    /// equal in I and Q, and with nothing in common between them over a long stretch.
    /// Two emitters mirrored about the tuned frequency, or one on it, are not, and from
    /// those the figures here are wrong with nothing to show it. A sample at full scale
    /// is in the sums like any other.
    ///
    /// `None` with fewer than three samples (two always lie on one line), a branch with
    /// nothing in it, one branch a copy of the other, sums too long for the arithmetic,
    /// or branches further apart than a correction is for. The figures come from sums
    /// over the samples, so from few samples they are figures of chance.
    pub fn correction(&self) -> Option<Correction> {
        let n = Some(self.samples as i128).filter(|n| *n >= 3)?;
        let about_mean = |sum2: i128, a: i64, b: i64| n.checked_mul(sum2)?.checked_sub(a as i128 * b as i128);
        let mut ii = about_mean(i128::try_from(self.sum_i2).ok()?, self.sum_i, self.sum_i)?;
        let mut qq = about_mean(i128::try_from(self.sum_q2).ok()?, self.sum_q, self.sum_q)?;
        let mut iq = about_mean(self.sum_iq, self.sum_i, self.sum_q)?;
        if ii <= 0 || qq <= 0 {
            return None;
        }
        // the three keep their ratios when all are made small enough to multiply
        let bits = 128 - ii.max(qq).max(iq.abs()).leading_zeros();
        let spare = bits.saturating_sub(60);
        (ii, qq, iq) = (ii >> spare, qq >> spare, iq >> spare);
        if ii == 0 {
            return None;
        }
        let leak = iq * ONE_Q16 as i128 / ii;
        // what is left of Q's power with I's part out of it
        let rest = qq - iq * iq / ii;
        if rest <= 0 || leak.abs() > MOST_LEAK_Q16 {
            return None;
        }
        let gain = (((ii as u128) << 32) / rest as u128).isqrt();
        if !GAIN_RANGE_Q16.contains(&gain) {
            return None;
        }
        Some(Correction { dc_milli: self.dc_milli()?, leak_q16: leak as i32, gain_q16: gain as u32 })
    }

    /// Samples at full scale, in a million.
    pub fn at_full_scale_ppm(&self) -> Option<u32> {
        (self.samples > 0).then(|| (self.at_full_scale as u128 * 1_000_000 / self.samples as u128) as u32)
    }

    fn sample(&mut self, i: i16, q: i16) {
        self.samples += 1;
        self.sum_i += i as i64;
        self.sum_q += q as i64;
        self.sum_i2 += (i as i32 * i as i32) as u128;
        self.sum_q2 += (q as i32 * q as i32) as u128;
        self.sum_iq += (i as i32 * q as i32) as i128;
        let edge = |v: i16| v >= self.full_scale || v < -self.full_scale;
        self.at_full_scale += (edge(i) || edge(q)) as u64;
    }

    fn event(&mut self, event: &Event, centre_hz: u64, window_us: u32) {
        let over_centre = |centre: u64, width: u32| centre.abs_diff(centre_hz) <= width as u64 / 2;
        match event {
            Event::Detection(d) => self.firings[slot(d.evidence.source)] += 1,
            Event::Span(s) => {
                self.spans += 1;
                self.spans_at_centre += over_centre(s.centre_hz, s.width_hz) as u32;
            }
            Event::Steady(s) => {
                self.firings[slot(s.evidence.source)] += 1;
                self.firings_at_centre += over_centre(s.found.centre_hz, s.found.width_hz) as u32;
            }
            Event::Periodic(p) => {
                self.firings[slot(p.evidence.source)] += 1;
                self.firings_at_centre += over_centre(p.found.centre_hz, p.found.width_hz) as u32;
            }
            Event::Window(w) => {
                self.windows += 1;
                self.short_windows += (w.window.length_us < window_us) as u32;
                self.bursts += w.bursts as u64;
                self.unassigned += w.unassigned as u64;
                self.set_aside += w.set_aside as u64;
                self.too_short += w.too_short as u64;
                self.carriers += w.carriers as u64;
                self.lost += w.lost as u64;
                let (low, high) = self.floor_db10.unwrap_or((w.floor_db10, w.floor_db10));
                self.floor_db10 = Some((low.min(w.floor_db10), high.max(w.floor_db10)));
            }
            Event::ReceptionDegraded(_) => self.reception_degraded += 1,
            Event::ReceptionRestored(_) => self.reception_restored += 1,
        }
    }
}

/// Cuts the bytes of a recording, handed over in pieces of any length, into samples.
#[derive(Debug, Clone, Copy)]
struct Cut {
    /// Bytes in a sample.
    size: usize,
    /// The start of a sample whose end has not arrived.
    carry: [u8; 8],
    carried: usize,
}

impl Cut {
    fn new(format: Format) -> Cut {
        Cut { size: format.sample_bytes(), carry: [0; 8], carried: 0 }
    }

    /// `each` is given the bytes of every whole sample.
    fn push(&mut self, mut bytes: &[u8], mut each: impl FnMut(&[u8])) {
        if self.carried > 0 {
            let take = (self.size - self.carried).min(bytes.len());
            self.carry[self.carried..self.carried + take].copy_from_slice(&bytes[..take]);
            self.carried += take;
            bytes = &bytes[take..];
            if self.carried < self.size {
                return;
            }
            each(&self.carry[..self.size]);
            self.carried = 0;
        }
        let mut whole = bytes.chunks_exact(self.size);
        whole.by_ref().for_each(each);
        let rest = whole.remainder();
        self.carry[..rest.len()].copy_from_slice(rest);
        self.carried = rest.len();
    }
}

/// Samples converted at a time before they go to the transform.
const BATCH: usize = 64;

/// One recording on its way through the chain: frames of `N` samples, and a list of `M`
/// bursts a window.
pub struct Replay<const N: usize, const M: usize> {
    capture: Capture,
    window_us: u32,
    spectrum: Spectrum<N>,
    ingest: Ingest<N, M>,
    correction: Option<Correction>,
    cut: Cut,
    report: Report,
}

impl<const N: usize, const M: usize> Replay<N, M> {
    pub fn new(settings: Settings) -> Result<Self, Error> {
        let spectrum = spectrum_of::<N>(&settings.capture, settings.hop, settings.window)?;
        let mut pipeline = settings.pipeline;
        pipeline.spectrum.first_bin_hz = spectrum.first_bin_hz();
        pipeline.spectrum.bin_hz = spectrum.bin_hz();
        pipeline.spectrum.frame_us = spectrum.frame_us();
        let ingest = Ingest::new(pipeline).ok_or(Error::Pipeline)?;
        let report = Report { full_scale: settings.capture.format.full_scale(), ..Report::default() };
        Ok(Replay { capture: settings.capture, window_us: pipeline.window_us, spectrum, ingest, correction: settings.correction, cut: Cut::new(settings.capture.format), report })
    }

    /// The geometry the spectra have: frequency of bin 0, bin spacing, frame period.
    pub fn geometry(&self) -> (u64, u32, u32) {
        (self.spectrum.first_bin_hz(), self.spectrum.bin_hz(), self.spectrum.frame_us())
    }

    /// What has been counted so far.
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// The next bytes of the recording, in pieces of any length: a sample may be split
    /// between two calls. `sink` is given every event the pipeline reports.
    pub fn push_bytes(&mut self, bytes: &[u8], mut sink: impl FnMut(Event)) {
        let mut batch = [[0i16; 2]; BATCH];
        let mut n = 0;
        let mut cut = self.cut;
        cut.push(bytes, |raw| {
            batch[n] = self.sample(raw);
            n += 1;
            if n == BATCH {
                self.run(&batch, &mut sink);
                n = 0;
            }
        });
        self.cut = cut;
        self.run(&batch[..n], &mut sink);
    }

    /// The recording has ended: the window in progress is reported, and the report is
    /// complete. Samples that did not fill a last frame are counted and not transformed.
    pub fn finish(&mut self, mut sink: impl FnMut(Event)) -> Report {
        let Replay { ingest, report, capture, window_us, .. } = self;
        ingest.finish(|e| {
            report.event(&e, capture.centre_hz, *window_us);
            sink(e)
        });
        self.report.passed_over = self.ingest.passed_over();
        self.report.trailing_bytes = self.cut.carried as u8;
        self.cut.carried = 0;
        self.report
    }

    /// How long the samples read so far last, microseconds.
    pub fn duration_us(&self) -> u64 {
        (self.report.samples as u128 * 1_000_000 / self.capture.sample_rate_hz as u128) as u64
    }

    fn sample(&mut self, raw: &[u8]) -> [i16; 2] {
        let ([i, q], not_numbers) = self.capture.format.sample(raw);
        self.report.not_numbers += not_numbers;
        self.report.sample(i, q);
        let Some(correction) = self.correction else { return [i, q] };
        let (corrected, held) = correction.apply(i, q);
        self.report.corrected_held += held as u64;
        corrected
    }

    fn run(&mut self, samples: &[[i16; 2]], sink: &mut impl FnMut(Event)) {
        let Replay { spectrum, ingest, report, capture, window_us, .. } = self;
        spectrum.push(samples, |t_us, bins| {
            let mut seen = |e: Event| {
                report.event(&e, capture.centre_hz, *window_us);
                sink(e)
            };
            match ingest.push_frame(t_us, bins, &mut seen) {
                Ok(()) => report.frames += 1,
                Err(_) => report.frames_refused += 1,
            }
        });
    }
}

#[cfg(test)]
mod tests;
