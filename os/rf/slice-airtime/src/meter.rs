// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! The share of a window in which anything was on air in a slice, counted from the
//! spectra themselves.
//!
//! [`steady_detector::Detector`] gives a share only for a span it already followed from
//! the window before. A transmitter that sends for a moment now and then is new to it
//! each time and gets none, so a [`Tally`](crate::Tally) fed with spans alone never
//! counts it. A [`Meter`] runs beside the detector on the same spectra and counts, for
//! each slice, the frames in which any bin that lies wholly in the slice is on air. It
//! does not follow anything, so it has nothing to miss between windows.
//!
//! "On air" is the detector's own test and uses the detector's own figures: a level at
//! or above the floor of the window before plus [`Config::peak_threshold_db10`]. The
//! floor is the detector's, handed over in its report of each window. As with the
//! detector, the first window gives no share, and neither does a window whose floor
//! moved.
//!
//! What it counts is the slice, not a device: two transmitters that take turns are one
//! time on air. Bins that reach over a slice's edge are left out, so a slice the bins
//! do not line up with is watched in part, and a slice narrower than a bin not at all;
//! [`Meter::metered`] says which part. A strong transmitter beside a slice that spills
//! into its bins is counted as on air in it: the meter cannot tell.
//!
//! A spark or a switching supply is heard in every slice at once and is counted as on air
//! in each, unless [`Meter::passing_over`] is asked for.

use crate::{Reading, Slice};
use burst_extract::BandRise;
use steady_detector::{Config, WindowReport};

#[derive(Debug, Clone, Copy)]
struct Metered {
    slice: Slice,
    /// The first and the last bin that lie wholly in the slice.
    first: usize,
    last: usize,
    on_frames: u32,
}

/// The part of a slice a [`Meter`] watches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watched {
    pub slice: Slice,
    /// The edges of the bins that lie wholly in the slice.
    pub low_hz: u64,
    pub high_hz: u64,
}

/// At most `S` slices over spectra of one geometry.
#[derive(Debug, Clone)]
pub struct Meter<const S: usize> {
    /// Twice the lower edge of bin 0, Hz: bin 0 is centred on a frequency, so its edge
    /// may lie on a half.
    low2_hz: i128,
    bin_hz: u32,
    threshold_db10: i16,
    bins: usize,
    slots: [Option<Metered>; S],
    /// The floor of the window before, once there has been one.
    floor: Option<i16>,
    frames: u32,
    /// How far the whole band has to rise for a frame not to count; 0: no frame is left out.
    band_rise_db10: i16,
    band: BandRise,
    passed_over: u64,
}

impl<const S: usize> Meter<S> {
    /// A meter for spectra of `bins` levels with the geometry and the on-air threshold
    /// of `cfg`. `None` for a bin of no width, more than `S` slices, a slice wider than
    /// 32 bits of hertz hold, or when no slice holds a whole bin (as with no bins or no
    /// slices): there would be nothing to count.
    pub fn new(cfg: &Config, bins: usize, slices: &[Slice]) -> Option<Self> {
        if cfg.bin_hz == 0 || slices.len() > S {
            return None;
        }
        let low2_hz = 2 * cfg.first_bin_hz as i128 - cfg.bin_hz as i128;
        let mut slots = [None; S];
        let mut any = false;
        for (slot, s) in slots.iter_mut().zip(slices) {
            if s.low_hz >= s.high_hz || s.high_hz - s.low_hz > u32::MAX as u64 {
                return None;
            }
            let inside = |bin: usize| {
                let low2 = low2_hz + 2 * bin as i128 * cfg.bin_hz as i128;
                2 * s.low_hz as i128 <= low2 && low2 + 2 * cfg.bin_hz as i128 <= 2 * s.high_hz as i128
            };
            let Some(first) = (0..bins).find(|b| inside(*b)) else { continue };
            let last = (first..bins).take_while(|b| inside(*b)).last().unwrap_or(first);
            *slot = Some(Metered { slice: *s, first, last, on_frames: 0 });
            any = true;
        }
        any.then_some(Meter { low2_hz, bin_hz: cfg.bin_hz, threshold_db10: cfg.peak_threshold_db10, bins, slots, floor: None, frames: 0, band_rise_db10: 0, band: BandRise::default(), passed_over: 0 })
    }

    /// The same meter, for which nothing is on air in a frame in which the whole band
    /// rose by `rise_db10` (see [`BandRise::rose`]; it needs
    /// [`burst_extract::BAND_RISE_BINS`] bins). 0 leaves no frame out.
    ///
    /// Such a frame still belongs to its window, so a share is then of the whole window
    /// and no more than without this. What was truly on air in those frames is missed,
    /// and a transmitter strong enough to be heard over the whole band is one of the
    /// things that raise it.
    pub fn passing_over(mut self, rise_db10: i16) -> Self {
        self.band_rise_db10 = rise_db10;
        self
    }

    /// The frames left out since the meter was made.
    pub fn passed_over(&self) -> u64 {
        self.passed_over
    }

    /// The slices that hold at least one whole bin, and the part of each the bins cover,
    /// to the hertz below a half.
    pub fn metered(&self) -> impl Iterator<Item = Watched> + '_ {
        let edge = |bin: usize| ((self.low2_hz + 2 * bin as i128 * self.bin_hz as i128) / 2) as u64;
        self.slots.iter().flatten().map(move |m| Watched { slice: m.slice, low_hz: edge(m.first), high_hz: edge(m.last + 1) })
    }

    /// One spectrum, the same one the detector was given: levels in tenths of a
    /// decibel, lowest frequency first. `false`, and nothing counted, for a spectrum of
    /// another length.
    pub fn push_frame(&mut self, bins: &[i16]) -> bool {
        if bins.len() != self.bins {
            return false;
        }
        if let Some(floor) = self.floor {
            let limit = floor as i32 + self.threshold_db10 as i32;
            let rose = self.band.rose(self.band_rise_db10, bins.iter().map(|&b| b as i32 - floor as i32));
            self.passed_over += rose as u64;
            for m in self.slots.iter_mut().flatten() {
                if !rose && bins[m.first..=m.last].iter().any(|&b| b as i32 >= limit) {
                    m.on_frames += 1;
                }
            }
        }
        self.frames = self.frames.saturating_add(1);
        true
    }

    /// The detector closed a window with `report`: one reading for each slice watched,
    /// for a window of `window_us` in boot `boot`.
    ///
    /// A reading has no share when there was no floor yet, when the floor moved, or
    /// when the meter was not given exactly the frames the detector counted.
    pub fn close(&mut self, boot: u32, report: &WindowReport, window_us: u32, mut sink: impl FnMut(Reading)) {
        let measured = self.floor.is_some() && !report.floor_moved && self.frames == report.frames && self.frames != 0;
        for m in self.slots.iter_mut().flatten() {
            let on_air_pm = measured.then(|| (m.on_frames as u64 * 1_000 / self.frames as u64) as u16);
            let width_hz = (m.slice.high_hz - m.slice.low_hz) as u32;
            // a span that is the slice: `Slice::holds` takes its edges back out exactly
            sink(Reading { boot, start_us: report.start_us, window_us, centre_hz: m.slice.low_hz + width_hz as u64 / 2, width_hz, on_air_pm });
            m.on_frames = 0;
        }
        self.floor = Some(report.floor_db10);
        self.frames = 0;
    }
}

#[cfg(test)]
#[path = "meter_tests.rs"]
mod tests;
