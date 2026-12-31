// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # channel-occupancy
//!
//! The share of the time each 2.4 GHz 802.15.4 channel was occupied, from energy readings
//! a radio took on one channel at a time.
//!
//! A radio for 802.15.4 can say how much energy is on the channel it is tuned to without
//! receiving anything. One that goes round the sixteen channels, listens to each for a
//! stretch and says what it measured gives a [`Reading`]. A [`Meter`] adds the readings
//! up over a window and says of each channel how much of the window it was listened to,
//! and what share of the samples taken there were at or above a set level.
//!
//! # No frame, no address
//!
//! A [`Reading`] holds a channel, a time, a count of samples and three levels. There is
//! no field for a frame or for anything read out of one, and this crate has no parser.
//! What it gives says that there was energy on a channel, not whose.
//!
//! # What a figure is, and is not
//!
//! - The share is of samples, not of time: of the samples taken on a channel in dwells
//!   that began in the window, how many were at or above the level. It is cut down to a
//!   whole part in a thousand.
//! - A channel that was listened to for less of the window than [`Setup::min_covered_pm`],
//!   or with fewer samples than [`Setup::min_samples`], gets no figure. It is never said
//!   to be empty.
//! - The floor is the lowest level stated in the window, and is given only when some
//!   sample there was below the level. A channel busy all the while has no floor.
//! - The mean is the mean of the levels as stated, each dwell by its samples. The levels
//!   are in decibels, so it is not a mean of power.
//! - Everything in a reading is the radio's word. A reading whose own figures do not fit
//!   each other is refused and counted, and changes nothing else.
//!
//! # The window
//!
//! A window begins with the first reading after the one before closed, and is closed by
//! the first reading that begins [`Setup::window_us`] or more after it, or by
//! [`Meter::close`]. A dwell that runs past that length belongs to the window it began
//! in, and the window is then as long as that dwell makes it ([`Window::span_us`]). So
//! every microsecond listened and every sample lies in exactly one window, and since the
//! radio listens to one channel at a time the shares of all channels add up to no more
//! than the whole.
//!
//! # What has changed
//!
//! [`change::Follow`] takes the shares window after window and says when a channel that
//! was quiet has been occupied for longer than a set time, and the other way round.
//!
//! # Where the numbers come from
//!
//! Channels 11 to 26 at 2405 to 2480 MHz, 5 MHz apart, are the plan in
//! `docs/hardware/RF_FREQUENCY_COVERAGE.md`. How wide the radio's measurement is, how
//! good its level is, the level a sample counts from and every minimum are the caller's
//! to state ([`Setup`]): nothing has been measured, and there is no default.

use sensor_ingest::{Detail, Observation, Unit};

pub mod change;

/// The first and the last channel of the plan, and how many there are.
pub const FIRST: u8 = 11;
pub const LAST: u8 = 26;
pub const CHANNELS: usize = 16;
/// The centre of the first channel, and the distance from one to the next, kHz.
pub const FIRST_CENTRE_KHZ: u32 = 2_405_000;
pub const SPACING_KHZ: u32 = 5_000;

/// The centre of a channel, kHz. `None` for a channel the plan does not have.
pub const fn centre_khz(channel: u8) -> Option<u32> {
    if channel < FIRST || channel > LAST {
        return None;
    }
    Some(FIRST_CENTRE_KHZ + (channel - FIRST) as u32 * SPACING_KHZ)
}

/// The channel with this centre. `None` for any other frequency.
pub const fn channel_of(centre_khz: u32) -> Option<u8> {
    if centre_khz < FIRST_CENTRE_KHZ || !(centre_khz - FIRST_CENTRE_KHZ).is_multiple_of(SPACING_KHZ) {
        return None;
    }
    let steps = (centre_khz - FIRST_CENTRE_KHZ) / SPACING_KHZ;
    if steps >= CHANNELS as u32 {
        return None;
    }
    Some(FIRST + steps as u8)
}

/// What the radio measured while it listened to one channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    pub channel: u8,
    /// When it began to listen, on a clock that does not go back, and for how long.
    pub start_us: u64,
    pub dwell_us: u32,
    /// The samples it took, and how many were at or above [`Setup::level_cdb`].
    pub samples: u16,
    pub above: u16,
    /// The lowest, the mean and the highest of the samples, hundredths of a dB.
    pub lowest_cdb: i16,
    pub mean_cdb: i16,
    pub highest_cdb: i16,
}

/// What the caller states. There is no default: nothing has been measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setup {
    /// The length of a window, microseconds.
    pub window_us: u32,
    /// The longest a dwell may be. No longer than a window.
    pub max_dwell_us: u32,
    /// The level the radio was told to count a sample from, hundredths of a dB.
    pub level_cdb: i16,
    /// The least share of a window, per mille, and the fewest samples, for a figure.
    pub min_covered_pm: u16,
    pub min_samples: u32,
    /// How wide the radio's measurement is, kHz, what its levels are relative to, and how
    /// far off a level may be, hundredths of a dB: all three as its maker states them.
    pub width_khz: u32,
    pub unit: Unit,
    pub uncertainty_cdb: u16,
}

/// What is wrong with a [`Setup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetupError {
    /// A window of no length, or one that with the longest dwell does not fit the field.
    Window,
    /// A dwell of no length, or longer than a window.
    Dwell,
    /// A least share of nothing, or of more than the whole.
    Covered,
    /// No samples asked for.
    Samples,
    /// A measurement of no width.
    Width,
}

impl Setup {
    pub const fn check(&self) -> Result<(), SetupError> {
        if self.window_us == 0 || self.window_us.checked_add(self.max_dwell_us).is_none() {
            return Err(SetupError::Window);
        }
        if self.max_dwell_us == 0 || self.max_dwell_us > self.window_us {
            return Err(SetupError::Dwell);
        }
        if self.min_covered_pm == 0 || self.min_covered_pm > 1_000 {
            return Err(SetupError::Covered);
        }
        if self.min_samples == 0 {
            return Err(SetupError::Samples);
        }
        if self.width_khz == 0 {
            return Err(SetupError::Width);
        }
        Ok(())
    }
}

/// Why a reading was not counted. The first that applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A channel the plan does not have.
    NoSuchChannel,
    /// No samples, or no time.
    Empty,
    /// A dwell longer than [`Setup::max_dwell_us`].
    TooLong,
    /// Its own figures do not fit each other: more samples above the level than were
    /// taken, a mean outside the lowest and the highest, or counts that the levels deny.
    Inconsistent,
    /// It begins before the reading before it ended, or ends after the clock does.
    Overlaps,
}

/// What became of every reading offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stats {
    pub counted: u64,
    pub no_such_channel: u64,
    pub empty: u64,
    pub too_long: u64,
    pub inconsistent: u64,
    pub overlaps: u64,
    /// Windows closed.
    pub windows: u64,
}

/// What a window says of one channel when it was listened to enough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Figures {
    /// The share of the samples at or above the level, per mille, cut down.
    pub occupancy_pm: u16,
    /// The mean of the levels as stated, cut down, and the highest.
    pub mean_cdb: i16,
    pub peak_cdb: i16,
    /// The lowest level, when some sample was below the level.
    pub floor_cdb: Option<i16>,
}

/// One channel over one window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Heard {
    /// The time the radio listened to it, and the samples it took there.
    pub listened_us: u32,
    pub samples: u64,
    /// `None` when that was too little to say anything.
    pub figures: Option<Figures>,
}

/// A window that closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// When its first dwell began, and from then to its end: the length set, or to the
    /// end of its last dwell where that is later.
    pub start_us: u64,
    pub span_us: u32,
    /// Channel 11 first.
    pub channels: [Heard; CHANNELS],
    width_khz: u32,
    unit: Unit,
    uncertainty_cdb: u16,
}

impl Window {
    /// What was heard on a channel. `None` for a channel the plan does not have.
    pub fn heard(&self, channel: u8) -> Option<&Heard> {
        centre_khz(channel).map(|_| &self.channels[(channel - FIRST) as usize])
    }

    /// The share of the window the radio listened to a channel, per mille, cut down.
    pub fn covered_pm(&self, channel: u8) -> Option<u16> {
        let heard = self.heard(channel)?;
        Some((heard.listened_us as u64 * 1_000 / self.span_us as u64) as u16)
    }

    fn observation(&self, channel: u8, value_cdb: i16, detail: Detail<'static>) -> Option<Observation<'static>> {
        Some(Observation { gain: 0, uncertainty_cdb: self.uncertainty_cdb, centre_khz: centre_khz(channel)?, width_khz: self.width_khz, window_us: self.span_us, value_cdb, unit: self.unit, detail })
    }

    /// A channel's figures as a band aggregate: the mean, the highest and the share.
    /// `None` without figures.
    pub fn aggregate(&self, channel: u8) -> Option<Observation<'static>> {
        let figures = self.heard(channel)?.figures?;
        self.observation(channel, figures.mean_cdb, Detail::Aggregate { peak_cdb: figures.peak_cdb, occupancy_pm: figures.occupancy_pm })
    }

    /// A channel's floor as a noise floor, with the share of the window it was measured
    /// in. `None` without one.
    pub fn floor(&self, channel: u8) -> Option<Observation<'static>> {
        let floor = self.heard(channel)?.figures?.floor_cdb?;
        self.observation(channel, floor, Detail::Floor { covered_pm: self.covered_pm(channel)? })
    }
}

/// What is added up for one channel while a window is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tally {
    listened_us: u64,
    samples: u64,
    above: u64,
    /// The sum of each dwell's mean by its samples.
    level: i128,
    lowest: i16,
    highest: i16,
}

const NOTHING: Tally = Tally { listened_us: 0, samples: 0, above: 0, level: 0, lowest: i16::MAX, highest: i16::MIN };

/// Adds readings up, window after window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meter {
    setup: Setup,
    /// When the open window began.
    open: Option<u64>,
    /// When the last reading counted ended.
    until_us: u64,
    tallies: [Tally; CHANNELS],
    stats: Stats,
}

impl Meter {
    pub fn new(setup: Setup) -> Result<Meter, SetupError> {
        setup.check()?;
        Ok(Meter { setup, open: None, until_us: 0, tallies: [NOTHING; CHANNELS], stats: Stats::default() })
    }

    pub fn setup(&self) -> &Setup {
        &self.setup
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// When the open window began, if one is open.
    pub fn open_since(&self) -> Option<u64> {
        self.open
    }

    fn judge(&self, reading: &Reading) -> Result<u64, Refused> {
        if centre_khz(reading.channel).is_none() {
            return Err(Refused::NoSuchChannel);
        }
        if reading.samples == 0 || reading.dwell_us == 0 {
            return Err(Refused::Empty);
        }
        if reading.dwell_us > self.setup.max_dwell_us {
            return Err(Refused::TooLong);
        }
        let level = self.setup.level_cdb;
        let levels = reading.lowest_cdb <= reading.mean_cdb && reading.mean_cdb <= reading.highest_cdb;
        // what the counts say of the levels: some sample at or above, and some below
        let some_above = reading.above > 0;
        let some_below = reading.above < reading.samples;
        if reading.above > reading.samples || !levels || some_above != (reading.highest_cdb >= level) || some_below != (reading.lowest_cdb < level) {
            return Err(Refused::Inconsistent);
        }
        match reading.start_us.checked_add(reading.dwell_us as u64) {
            Some(end) if reading.start_us >= self.until_us => Ok(end),
            _ => Err(Refused::Overlaps),
        }
    }

    /// Counts a reading. A refused one changes nothing but its count. Gives the window
    /// before, if this reading begins after it and so closes it.
    pub fn reading(&mut self, reading: &Reading) -> Result<Option<Window>, Refused> {
        let end = match self.judge(reading) {
            Ok(end) => end,
            Err(why) => {
                let count = match why {
                    Refused::NoSuchChannel => &mut self.stats.no_such_channel,
                    Refused::Empty => &mut self.stats.empty,
                    Refused::TooLong => &mut self.stats.too_long,
                    Refused::Inconsistent => &mut self.stats.inconsistent,
                    Refused::Overlaps => &mut self.stats.overlaps,
                };
                *count += 1;
                return Err(why);
            }
        };
        let closed = self.close(reading.start_us);
        self.open.get_or_insert(reading.start_us);
        let tally = &mut self.tallies[(reading.channel - FIRST) as usize];
        tally.listened_us += reading.dwell_us as u64;
        tally.samples += reading.samples as u64;
        tally.above += reading.above as u64;
        tally.level += reading.mean_cdb as i128 * reading.samples as i128;
        tally.lowest = tally.lowest.min(reading.lowest_cdb);
        tally.highest = tally.highest.max(reading.highest_cdb);
        self.until_us = end;
        self.stats.counted += 1;
        Ok(closed)
    }

    /// Closes the open window if its length has passed by `now_us` on the readings'
    /// clock, and gives it. Nothing while it has not, or with none open.
    pub fn close(&mut self, now_us: u64) -> Option<Window> {
        let start_us = self.open?;
        if now_us.saturating_sub(start_us) < self.setup.window_us as u64 {
            return None;
        }
        // to the end of the last dwell where that is past the length: no further than
        // the longest dwell, which fits by the setup
        let span = (self.until_us - start_us).max(self.setup.window_us as u64);
        let setup = self.setup;
        let channels = self.tallies.map(|tally| {
            let enough = tally.listened_us * 1_000 / span >= setup.min_covered_pm as u64 && tally.samples >= setup.min_samples as u64;
            let figures = enough.then(|| Figures {
                occupancy_pm: (tally.above * 1_000 / tally.samples) as u16,
                mean_cdb: tally.level.div_euclid(tally.samples as i128) as i16,
                peak_cdb: tally.highest,
                floor_cdb: (tally.lowest < setup.level_cdb).then_some(tally.lowest),
            });
            Heard { listened_us: tally.listened_us as u32, samples: tally.samples, figures }
        });
        (self.open, self.tallies) = (None, [NOTHING; CHANNELS]);
        self.stats.windows += 1;
        Some(Window { start_us, span_us: span as u32, channels, width_khz: setup.width_khz, unit: setup.unit, uncertainty_cdb: setup.uncertainty_cdb })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETUP: Setup = Setup { window_us: 1_000_000, max_dwell_us: 50_000, level_cdb: -8_500, min_covered_pm: 20, min_samples: 100, width_khz: 2_000, unit: Unit::CentiDbm, uncertainty_cdb: 600 };

    /// A dwell of 10 ms with 80 samples, so many of them at -60 dBm and the rest at -95.
    fn dwell(channel: u8, start_us: u64, above: u16) -> Reading {
        let (low, high) = (if above < 80 { -9_500 } else { -6_000 }, if above > 0 { -6_000 } else { -9_500 });
        let mean = ((-6_000i32 * above as i32 + -9_500 * (80 - above as i32)).div_euclid(80)) as i16;
        Reading { channel, start_us, dwell_us: 10_000, samples: 80, above, lowest_cdb: low, mean_cdb: mean, highest_cdb: high }
    }

    #[test]
    fn the_channels_are_the_plan_and_each_lies_in_a_published_band() {
        assert_eq!((centre_khz(11), centre_khz(26), centre_khz(10), centre_khz(27)), (Some(2_405_000), Some(2_480_000), None, None));
        assert_eq!((LAST - FIRST) as usize + 1, CHANNELS);
        // a frequency is a channel's only when it is its centre
        assert_eq!((channel_of(2_405_000), channel_of(2_480_000), channel_of(2_400_000), channel_of(2_485_000), channel_of(2_407_500), channel_of(0)), (Some(11), Some(26), None, None, None, None));
        for channel in FIRST..=LAST {
            let centre = centre_khz(channel).unwrap();
            assert_eq!(channel_of(centre), Some(channel));
            assert_eq!((centre - FIRST_CENTRE_KHZ) % SPACING_KHZ, 0);
            assert!(band_plan::containing(centre as u64 * 1_000, SETUP.width_khz as u64 * 1_000).next().is_some(), "channel {channel} lies in no band of the plan");
        }
    }

    #[test]
    fn a_setup_states_everything_or_is_refused() {
        assert_eq!(SETUP.check(), Ok(()));
        assert_eq!(Setup { window_us: 0, ..SETUP }.check(), Err(SetupError::Window));
        assert_eq!(Setup { window_us: u32::MAX, ..SETUP }.check(), Err(SetupError::Window));
        assert_eq!(Setup { max_dwell_us: 0, ..SETUP }.check(), Err(SetupError::Dwell));
        assert_eq!(Setup { max_dwell_us: 1_000_001, ..SETUP }.check(), Err(SetupError::Dwell));
        assert_eq!(Setup { max_dwell_us: 1_000_000, ..SETUP }.check(), Ok(()));
        assert_eq!(Setup { min_covered_pm: 0, ..SETUP }.check(), Err(SetupError::Covered));
        assert_eq!(Setup { min_covered_pm: 1_001, ..SETUP }.check(), Err(SetupError::Covered));
        assert_eq!(Setup { min_samples: 0, ..SETUP }.check(), Err(SetupError::Samples));
        assert_eq!(Setup { width_khz: 0, ..SETUP }.check(), Err(SetupError::Width));
        assert!(Meter::new(Setup { width_khz: 0, ..SETUP }).is_err());
    }

    #[test]
    fn a_window_says_the_share_of_each_channel() {
        let mut meter = Meter::new(SETUP).unwrap();
        // six rounds of the sixteen channels; channel 15 is busy a quarter of the time,
        // channel 20 all of it, the rest never
        let mut t = 0;
        for _ in 0..6 {
            for channel in FIRST..=LAST {
                let above = match channel {
                    15 => 20,
                    20 => 80,
                    _ => 0,
                };
                assert_eq!(meter.reading(&dwell(channel, t, above)), Ok(None));
                t += 10_000;
            }
        }
        assert_eq!((meter.close(999_999), meter.open_since()), (None, Some(0)));
        let window = meter.close(1_000_000).unwrap();
        assert_eq!((window.start_us, window.span_us, meter.open_since(), meter.close(u64::MAX)), (0, 1_000_000, None, None));
        for channel in FIRST..=LAST {
            let heard = window.heard(channel).unwrap();
            assert_eq!((heard.listened_us, heard.samples, window.covered_pm(channel)), (60_000, 480, Some(60)));
            let figures = heard.figures.unwrap();
            let want = match channel {
                15 => Figures { occupancy_pm: 250, mean_cdb: -8_625, peak_cdb: -6_000, floor_cdb: Some(-9_500) },
                // busy all the while: no sample says what is there when nothing transmits
                20 => Figures { occupancy_pm: 1_000, mean_cdb: -6_000, peak_cdb: -6_000, floor_cdb: None },
                _ => Figures { occupancy_pm: 0, mean_cdb: -9_500, peak_cdb: -9_500, floor_cdb: Some(-9_500) },
            };
            assert_eq!(figures, want, "channel {channel}");
        }
        assert_eq!((window.heard(10), window.heard(27), window.covered_pm(27), window.aggregate(27), window.floor(10)), (None, None, None, None, None));
        assert_eq!(meter.stats(), Stats { counted: 96, windows: 1, ..Stats::default() });

        // as the observations the node's path takes
        let busy = window.aggregate(15).unwrap();
        assert_eq!(busy, Observation { gain: 0, uncertainty_cdb: 600, centre_khz: 2_425_000, width_khz: 2_000, window_us: 1_000_000, value_cdb: -8_625, unit: Unit::CentiDbm, detail: Detail::Aggregate { peak_cdb: -6_000, occupancy_pm: 250 } });
        assert_eq!(window.floor(15).unwrap().detail, Detail::Floor { covered_pm: 60 });
        assert_eq!((window.floor(15).unwrap().value_cdb, window.floor(20)), (-9_500, None));
        assert!(!busy.identifying());
    }

    #[test]
    fn a_channel_listened_to_too_little_gets_no_figure_and_is_not_called_empty() {
        let mut meter = Meter::new(SETUP).unwrap();
        // 10 ms of a second is a hundredth: under the least share
        meter.reading(&dwell(11, 0, 0)).unwrap();
        // enough time and too few samples
        for k in 0..3 {
            meter.reading(&Reading { samples: 30, above: 0, ..dwell(12, 10_000 + k * 10_000, 0) }).unwrap();
        }
        // enough of both
        for k in 0..2 {
            meter.reading(&dwell(13, 40_000 + k * 10_000, 0)).unwrap();
        }
        let window = meter.close(1_000_000).unwrap();
        assert_eq!(*window.heard(11).unwrap(), Heard { listened_us: 10_000, samples: 80, figures: None });
        assert_eq!(*window.heard(12).unwrap(), Heard { listened_us: 30_000, samples: 90, figures: None });
        assert_eq!(window.heard(13).unwrap().figures.map(|f| f.occupancy_pm), Some(0));
        assert_eq!(*window.heard(14).unwrap(), Heard::default());
        assert_eq!((window.aggregate(11), window.floor(12), window.aggregate(14)), (None, None, None));
        assert!(window.aggregate(13).is_some() && window.floor(13).is_some());
    }

    #[test]
    fn a_reading_that_does_not_fit_is_refused_and_changes_nothing() {
        let mut meter = Meter::new(SETUP).unwrap();
        meter.reading(&dwell(11, 1_000, 40)).unwrap();
        let before = meter.clone();
        let good = dwell(12, 11_000, 40);
        let cases = [
            (Reading { channel: 10, ..good }, Refused::NoSuchChannel),
            (Reading { channel: 27, ..good }, Refused::NoSuchChannel),
            (Reading { samples: 0, above: 0, ..good }, Refused::Empty),
            (Reading { dwell_us: 0, ..good }, Refused::Empty),
            (Reading { dwell_us: 50_001, ..good }, Refused::TooLong),
            (Reading { above: 81, ..good }, Refused::Inconsistent),
            (Reading { mean_cdb: -9_501, ..good }, Refused::Inconsistent),
            (Reading { mean_cdb: -5_999, ..good }, Refused::Inconsistent),
            // samples above the level, and no level that high
            (Reading { highest_cdb: -8_501, mean_cdb: -9_000, ..good }, Refused::Inconsistent),
            // none above, and a level that high
            (Reading { above: 0, ..good }, Refused::Inconsistent),
            // samples below the level, and no level that low
            (Reading { lowest_cdb: -8_500, ..good }, Refused::Inconsistent),
            // none below, and a level that low
            (Reading { above: 80, ..good }, Refused::Inconsistent),
            // it began before the one before ended
            (Reading { start_us: 10_999, ..good }, Refused::Overlaps),
            (Reading { start_us: 0, ..good }, Refused::Overlaps),
            (Reading { start_us: u64::MAX - 9_999, ..good }, Refused::Overlaps),
        ];
        for (k, (reading, why)) in cases.iter().enumerate() {
            assert_eq!(meter.reading(reading), Err(*why), "case {k}");
        }
        assert_eq!(meter.stats(), Stats { counted: 1, no_such_channel: 2, empty: 2, too_long: 1, inconsistent: 7, overlaps: 3, windows: 0 });
        let mut same = meter.clone();
        same.stats = before.stats;
        assert_eq!(same, before);
        // the first that applies: no such channel before anything else, an empty one
        // before one that is too long, and so on down
        assert_eq!(meter.reading(&Reading { channel: 0, samples: 0, dwell_us: u32::MAX, above: 9, start_us: 0, ..good }), Err(Refused::NoSuchChannel));
        assert_eq!(meter.reading(&Reading { samples: 0, dwell_us: u32::MAX, above: 9, start_us: 0, ..good }), Err(Refused::Empty));
        assert_eq!(meter.reading(&Reading { dwell_us: u32::MAX, above: 81, start_us: 0, ..good }), Err(Refused::TooLong));
        assert_eq!(meter.reading(&Reading { above: 81, start_us: 0, ..good }), Err(Refused::Inconsistent));
        // a reading right at the end of the one before, and one ending with the clock
        assert_eq!(meter.reading(&good), Ok(None));
        assert_eq!(meter.reading(&Reading { start_us: u64::MAX - 10_000, ..good }).map(|w| w.is_some()), Ok(true));
    }

    #[test]
    fn a_window_is_closed_by_the_first_reading_after_its_length() {
        let mut meter = Meter::new(SETUP).unwrap();
        // the first window begins with its first reading, wherever that is
        assert_eq!(meter.reading(&dwell(11, 5_000_000, 0)), Ok(None));
        assert_eq!(meter.reading(&dwell(11, 5_500_000, 0)), Ok(None));
        // a dwell that begins inside the length and runs past it belongs to this window
        assert_eq!(meter.reading(&dwell(12, 5_995_000, 80)), Ok(None));
        assert_eq!(meter.close(5_999_999), None);
        // the next begins after the length: it closes the window, and opens its own
        let first = meter.reading(&dwell(13, 6_005_000, 0)).unwrap().unwrap();
        assert_eq!((first.start_us, first.span_us), (5_000_000, 1_005_000));
        assert_eq!((first.heard(11).unwrap().listened_us, first.heard(12).unwrap().listened_us, first.heard(13).unwrap().listened_us), (20_000, 10_000, 0));
        assert_eq!(meter.open_since(), Some(6_005_000));
        // a long silence: the window closes when asked, as long as was set
        let second = meter.close(60_000_000).unwrap();
        assert_eq!((second.start_us, second.span_us, second.heard(13).unwrap().samples), (6_005_000, 1_000_000, 80));
        assert_eq!((meter.close(u64::MAX), meter.stats().windows), (None, 2));
        // and the one after begins with its own first reading
        assert_eq!(meter.reading(&dwell(26, 90_000_000, 0)), Ok(None));
        assert_eq!(meter.open_since(), Some(90_000_000));
    }

    #[test]
    fn the_shares_of_all_channels_are_no_more_than_the_whole() {
        // one channel all the while, with the longest dwell there is, running past the end
        let setup = Setup { window_us: 100_000, max_dwell_us: 100_000, min_covered_pm: 1_000, min_samples: 1, ..SETUP };
        let mut meter = Meter::new(setup).unwrap();
        meter.reading(&Reading { dwell_us: 99_999, ..dwell(18, 0, 80) }).unwrap();
        meter.reading(&Reading { dwell_us: 100_000, ..dwell(18, 99_999, 80) }).unwrap();
        let window = meter.close(u64::MAX).unwrap();
        assert_eq!((window.span_us, window.covered_pm(18), window.heard(18).unwrap().figures.map(|f| f.occupancy_pm)), (199_999, Some(1_000), Some(1_000)));
        assert_eq!((FIRST..=LAST).map(|c| window.covered_pm(c).unwrap() as u32).sum::<u32>(), 1_000);
    }

    #[test]
    fn the_mean_is_cut_down_and_stays_between_the_lowest_and_the_highest() {
        let setup = Setup { min_covered_pm: 1, min_samples: 1, ..SETUP };
        let mut meter = Meter::new(setup).unwrap();
        // one sample at -85.01 dBm and two at -85.02: the mean is -85.0167, cut down to -85.02
        meter.reading(&Reading { channel: 11, start_us: 0, dwell_us: 10, samples: 1, above: 0, lowest_cdb: -8_501, mean_cdb: -8_501, highest_cdb: -8_501 }).unwrap();
        meter.reading(&Reading { channel: 11, start_us: 10, dwell_us: 10_000, samples: 2, above: 0, lowest_cdb: -8_502, mean_cdb: -8_502, highest_cdb: -8_502 }).unwrap();
        // the two ends of the scale
        meter.reading(&Reading { channel: 12, start_us: 20_000, dwell_us: 10_000, samples: u16::MAX, above: 0, lowest_cdb: i16::MIN, mean_cdb: i16::MIN, highest_cdb: i16::MIN }).unwrap();
        meter.reading(&Reading { channel: 13, start_us: 30_000, dwell_us: 10_000, samples: u16::MAX, above: u16::MAX, lowest_cdb: i16::MAX, mean_cdb: i16::MAX, highest_cdb: i16::MAX }).unwrap();
        // one part in three is 333 in a thousand, cut down
        meter.reading(&Reading { channel: 14, start_us: 40_000, dwell_us: 10_000, samples: 3, above: 1, lowest_cdb: -9_000, mean_cdb: -8_000, highest_cdb: -7_000 }).unwrap();
        let window = meter.close(u64::MAX).unwrap();
        let figures = |channel| window.heard(channel).unwrap().figures.unwrap();
        assert_eq!(figures(11), Figures { occupancy_pm: 0, mean_cdb: -8_502, peak_cdb: -8_501, floor_cdb: Some(-8_502) });
        assert_eq!(figures(12), Figures { occupancy_pm: 0, mean_cdb: i16::MIN, peak_cdb: i16::MIN, floor_cdb: Some(i16::MIN) });
        assert_eq!(figures(13), Figures { occupancy_pm: 1_000, mean_cdb: i16::MAX, peak_cdb: i16::MAX, floor_cdb: None });
        assert_eq!(figures(14).occupancy_pm, 333);
    }

    #[test]
    fn what_a_window_gives_is_a_record_the_node_takes() {
        use sensor_ingest::{decode, encode, Body, Header, Record, TimeSource, UnitTime};
        let mut meter = Meter::new(SETUP).unwrap();
        for k in 0..4 {
            meter.reading(&dwell(22, k * 10_000, 20)).unwrap();
        }
        let window = meter.close(1_000_000).unwrap();
        let header = Header { minor: 0, key_ref: 7, boot: 1, seq: 0, time: UnitTime { mono_us: window.start_us, wall_us: None, uncertainty_us: None, source: TimeSource::None } };
        for observation in [window.aggregate(22).unwrap(), window.floor(22).unwrap()] {
            let record = Record { header, body: Body::Observation(observation) };
            let mut bytes = [0u8; sensor_ingest::MAX_RECORD];
            let n = encode(&record, &mut bytes).expect("a figure the record layout has no room for");
            assert_eq!(decode(&bytes[..n]), Ok(record));
        }
    }

    #[test]
    fn many_samples_in_too_short_a_time_are_not_enough() {
        // a hundredth of the window where two hundredths are asked for
        let mut meter = Meter::new(SETUP).unwrap();
        meter.reading(&Reading { samples: 5_000, ..dwell(11, 0, 0) }).unwrap();
        assert_eq!(meter.close(1_000_000).unwrap().heard(11).unwrap().figures, None);
    }

    #[test]
    fn a_floor_is_only_what_lies_below_the_level() {
        for (lowest_cdb, above, floor) in [(-8_500, 200, None), (-8_501, 199, Some(-8_501))] {
            let mut meter = Meter::new(SETUP).unwrap();
            meter.reading(&Reading { channel: 11, start_us: 0, dwell_us: 20_000, samples: 200, above, lowest_cdb, mean_cdb: -8_000, highest_cdb: -6_000 }).unwrap();
            assert_eq!(meter.close(1_000_000).unwrap().heard(11).unwrap().figures.unwrap().floor_cdb, floor);
        }
    }
}
