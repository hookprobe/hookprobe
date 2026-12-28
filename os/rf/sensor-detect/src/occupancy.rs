// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Whether a band that was quiet has become occupied and stayed so, and the other way
//! round: the "occupancy; change" of the use-case matrix, for any band a sensor unit
//! reports an aggregate of.
//!
//! A sensor unit reports, window after window, what share of a band was occupied
//! ([`Band`]). A [`Watch`] is given the bands to follow and holds for each what the
//! shares have shown. The rule is the one `channel-occupancy` has for an 802.15.4 channel
//! ([`channel_occupancy::change`]), and it is that crate's code: a share at or above one
//! set share is occupied, one at or below another is quiet; a stretch of one kind longer
//! than its time shows the band as that; the first such stretch is not a change, and
//! after it the two changes take turns.
//!
//! # What this is not
//!
//! - **Not a transmitter, and not a network.** It says that the share a unit measured in
//!   a band rose and stayed up. It has no word for what was on air, and nothing here
//!   could find one: an aggregate holds a level, a peak and a share.
//! - **Not a condition and not an alert.** The schema's list of operational conditions is
//!   closed and has none for this. Rules and records belong to the kernel's rule path.
//! - **Not a threshold anybody measured.** The shares and the times are the set-up's, and
//!   what a unit counts as occupied is the unit's. There is no default.
//! - **Not one account for several gain states.** A band is followed by where it is. A
//!   unit that changes its gain changes what it counts as occupied, and this does not see it.

use crate::{Band, Stamp};
use channel_occupancy::change::{Kind, Refused, Times, Track};

/// A band to follow, as the unit's aggregates name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Followed {
    pub centre_khz: u32,
    pub width_khz: u32,
}

/// A band that was quiet has been occupied, or one that was occupied has been quiet, for
/// longer than the set time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Became {
    pub band: Followed,
    /// The boot of the unit the stretch was in.
    pub boot: u32,
    /// The start of the first window of the stretch, on the unit's clock.
    pub since_us: u64,
    /// The window that made the stretch long enough, and its share.
    pub at: Stamp,
    pub occupancy_pm: u16,
    /// From the start of the stretch that showed what stood before to the start of this
    /// one. `None` when the unit started again in between: its clock did too.
    pub after_us: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // a value handed to a sink once
pub enum Change {
    Occupied(Became),
    Quiet(Became),
}

impl Change {
    pub fn became(&self) -> &Became {
        match self {
            Change::Occupied(b) | Change::Quiet(b) => b,
        }
    }
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Aggregates used.
    pub used: u64,
    /// Aggregates of a band that is not followed.
    pub not_followed: u64,
    /// Aggregates of no length, or with a share above the whole.
    pub unfit: u64,
    /// Aggregates that began before the one before them ended, or came from an older boot.
    pub out_of_order: u64,
    /// Aggregates used whose share was neither occupied nor quiet.
    pub between: u64,
    /// Bands whose first stretch showed them quiet, and occupied.
    pub first_quiet: u64,
    pub first_occupied: u64,
    pub occupied: u64,
    pub quiet: u64,
}

/// What a [`Watch`] knows of one band.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub band: Followed,
    /// What the shares have shown, with the boot and the start of the stretch that showed
    /// it. `None` until a first stretch was long enough.
    pub shown: Option<(Kind, u32, u64)>,
    /// The boot and the end, on the unit's clock, of the last aggregate used.
    pub last_share: Option<(u32, u64)>,
}

/// One sensor's bands, at most `B`.
#[derive(Debug, Clone)]
pub struct Watch<const B: usize> {
    times: Times,
    bands: [Option<(Followed, Track)>; B],
    stats: Stats,
}

impl<const B: usize> Watch<B> {
    /// `None` for no band or more than `B`, a band with no centre or no width, the same
    /// band twice, or two shares that are not in order.
    pub fn new(times: Times, follow: &[Followed]) -> Option<Self> {
        if follow.is_empty() || follow.len() > B || !times.fit() {
            return None;
        }
        let mut bands = [None; B];
        for (i, band) in follow.iter().enumerate() {
            if band.centre_khz == 0 || band.width_khz == 0 || follow[..i].contains(band) {
                return None;
            }
            bands[i] = Some((*band, Track::default()));
        }
        Some(Watch { times, bands, stats: Stats::default() })
    }

    pub fn times(&self) -> Times {
        self.times
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// What is known of each band, in the order they were given.
    pub fn status(&self) -> impl Iterator<Item = Status> + '_ {
        self.bands.iter().flatten().map(|(band, track)| Status { band: *band, shown: track.shown(), last_share: track.last_share() })
    }

    /// One aggregate. `sink` is called if it changes what is said of its band. One that
    /// is passed over changes only its count.
    pub fn on_band(&mut self, b: &Band, mut sink: impl FnMut(Change)) {
        let of = Followed { centre_khz: b.centre_khz, width_khz: b.width_khz };
        let Some((band, track)) = self.bands.iter_mut().flatten().find(|(band, _)| *band == of) else {
            self.stats.not_followed += 1;
            return;
        };
        let (kind, moved) = match track.share(&self.times, b.boot, b.stamp.mono_us, b.window_us, b.occupancy_pm) {
            Ok(shown) => shown,
            Err(Refused::OutOfOrder) => {
                self.stats.out_of_order += 1;
                return;
            }
            Err(_) => {
                self.stats.unfit += 1;
                return;
            }
        };
        self.stats.used += 1;
        self.stats.between += kind.is_none() as u64;
        let Some(moved) = moved else { return };
        let Some((boot, since)) = moved.before else {
            match moved.kind {
                Kind::Quiet => self.stats.first_quiet += 1,
                Kind::Occupied => self.stats.first_occupied += 1,
            }
            return;
        };
        let became = Became {
            band: *band,
            boot: b.boot,
            since_us: moved.since_us,
            at: b.stamp,
            occupancy_pm: b.occupancy_pm,
            after_us: (boot == b.boot).then(|| moved.since_us.saturating_sub(since)),
        };
        sink(match moved.kind {
            Kind::Occupied => {
                self.stats.occupied += 1;
                Change::Occupied(became)
            }
            Kind::Quiet => {
                self.stats.quiet += 1;
                Change::Quiet(became)
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Source, Unit};

    const SECOND: u64 = 1_000_000;
    /// The three default channels of a long-range network at 868 MHz and the ships'
    /// calling channel: the centres are ones `band-plan` states. The widths are this
    /// test's: a band is followed as the unit's aggregates name it.
    const CHANNELS: [Followed; 4] = [
        Followed { centre_khz: 868_100, width_khz: 125 },
        Followed { centre_khz: 868_300, width_khz: 125 },
        Followed { centre_khz: 868_500, width_khz: 125 },
        Followed { centre_khz: 156_525, width_khz: 25 },
    ];
    /// Occupied from a tenth of a window, quiet up to a hundredth; occupied for longer
    /// than 30 s, quiet for longer than 60 s; windows of 10 s, and one that is missing is
    /// passed over.
    const TIMES: Times = Times { busy_pm: 100, quiet_pm: 10, hold_us: 30 * SECOND, clear_us: 60 * SECOND, max_gap_us: 15 * SECOND };

    fn band(of: Followed, boot: u32, window: u64, occupancy_pm: u16) -> Band {
        Band {
            boot,
            centre_khz: of.centre_khz,
            width_khz: of.width_khz,
            window_us: 10 * SECOND as u32,
            mean_cdb: -9_000,
            peak_cdb: -7_000,
            occupancy_pm,
            unit: Unit::CentiDbfs,
            gain: 1,
            uncertainty_cdb: 150,
            stamp: Stamp { mono_us: window * 10 * SECOND, wall_us: None, uncertainty_us: UNBOUNDED, source: Source::None },
        }
    }
    use crate::UNBOUNDED;

    /// Hands in one aggregate a window for one band and gives back what was said, with
    /// the window it was said in.
    fn run(watch: &mut Watch<4>, of: Followed, boot: u32, from: u64, shares: &[u16]) -> Vec<(u64, Change)> {
        let mut said = Vec::new();
        for (i, pm) in shares.iter().enumerate() {
            watch.on_band(&band(of, boot, from + i as u64, *pm), |c| said.push((from + i as u64, c)));
        }
        said
    }

    #[test]
    fn the_centres_followed_are_ones_the_band_plan_states() {
        for of in CHANNELS {
            assert!(band_plan::CENTRES.iter().any(|c| c.hz == of.centre_khz as u64 * 1_000), "{of:?}");
        }
    }

    #[test]
    fn a_watch_needs_bands_and_shares_in_order() {
        assert!(Watch::<4>::new(TIMES, &CHANNELS).is_some());
        assert!(Watch::<4>::new(TIMES, &[]).is_none());
        assert!(Watch::<3>::new(TIMES, &CHANNELS).is_none());
        assert!(Watch::<4>::new(TIMES, &[CHANNELS[0], CHANNELS[0]]).is_none());
        assert!(Watch::<4>::new(TIMES, &[Followed { centre_khz: 0, width_khz: 125 }]).is_none());
        assert!(Watch::<4>::new(TIMES, &[Followed { centre_khz: 868_100, width_khz: 0 }]).is_none());
        assert!(Watch::<4>::new(Times { quiet_pm: 100, ..TIMES }, &CHANNELS).is_none());
        // the same centre at another width is another band
        assert!(Watch::<4>::new(TIMES, &[CHANNELS[0], Followed { width_khz: 250, ..CHANNELS[0] }]).is_some());
    }

    #[test]
    fn a_channel_that_was_quiet_and_is_then_in_use_is_said_once() {
        let mut watch = Watch::<4>::new(TIMES, &CHANNELS).unwrap();
        // seven windows quiet: longer than a minute, and that is not a change
        assert!(run(&mut watch, CHANNELS[1], 1, 0, &[0, 0, 10, 0, 0, 0, 0]).is_empty());
        assert_eq!(watch.stats().first_quiet, 1);
        // in use: three windows are not longer than thirty seconds, four are
        let said = run(&mut watch, CHANNELS[1], 1, 7, &[150, 100, 400, 120, 300]);
        assert_eq!(said.len(), 1);
        let (window, Change::Occupied(b)) = said[0] else { panic!("not occupied") };
        assert_eq!((window, b.band, b.boot, b.since_us, b.at.mono_us, b.occupancy_pm, b.after_us), (10, CHANNELS[1], 1, 70 * SECOND, 100 * SECOND, 120, Some(70 * SECOND)));
        // and quiet again, seven windows later
        let said = run(&mut watch, CHANNELS[1], 1, 12, &[0; 7]);
        assert_eq!(said.len(), 1);
        let (window, Change::Quiet(b)) = said[0] else { panic!("not quiet") };
        assert_eq!((window, b.since_us, b.after_us), (18, 120 * SECOND, Some(50 * SECOND)));
        // nothing was said of the three other channels, and nothing is known of them
        assert!(watch.status().filter(|s| s.band != CHANNELS[1]).all(|s| s.shown.is_none() && s.last_share.is_none()));
        assert_eq!(watch.status().nth(1).unwrap().shown, Some((Kind::Quiet, 1, 120 * SECOND)));
    }

    #[test]
    fn a_band_first_seen_in_use_is_not_a_change() {
        let mut watch = Watch::<4>::new(TIMES, &CHANNELS).unwrap();
        assert!(run(&mut watch, CHANNELS[3], 1, 0, &[500; 12]).is_empty());
        assert_eq!((watch.stats().first_occupied, watch.stats().occupied), (1, 0));
    }

    #[test]
    fn each_band_is_followed_on_its_own() {
        let mut watch = Watch::<4>::new(TIMES, &CHANNELS).unwrap();
        let mut said = Vec::new();
        for window in 0..20 {
            for (i, of) in CHANNELS.iter().enumerate() {
                // the first is never in use, the second from window 8, the third always,
                // the fourth from window 8 with a share between the two
                let pm = match i {
                    0 => 0,
                    1 if window >= 8 => 200,
                    2 => 200,
                    3 if window >= 8 => 50,
                    _ => 0,
                };
                watch.on_band(&band(*of, 1, window, pm), |c| said.push((window, c.became().band, matches!(c, Change::Occupied(_)))));
            }
        }
        assert_eq!(said, [(11, CHANNELS[1], true)]);
        let stats = watch.stats();
        assert_eq!((stats.used, stats.first_quiet, stats.first_occupied, stats.between), (80, 3, 1, 12));
    }

    #[test]
    fn what_is_passed_over_changes_only_its_count() {
        let mut watch = Watch::<4>::new(TIMES, &CHANNELS).unwrap();
        run(&mut watch, CHANNELS[0], 1, 0, &[0; 7]);
        run(&mut watch, CHANNELS[0], 1, 7, &[200; 3]);
        let before: Vec<Status> = watch.status().collect();
        let mut said = Vec::new();
        // a band that is not followed: another centre, and another width
        watch.on_band(&band(Followed { centre_khz: 868_900, width_khz: 125 }, 1, 10, 200), |c| said.push(c));
        watch.on_band(&band(Followed { width_khz: 250, ..CHANNELS[0] }, 1, 10, 200), |c| said.push(c));
        // a share above the whole, a window of no length, a window before the last, an older boot
        watch.on_band(&band(CHANNELS[0], 1, 10, 1_001), |c| said.push(c));
        watch.on_band(&Band { window_us: 0, ..band(CHANNELS[0], 1, 10, 200) }, |c| said.push(c));
        watch.on_band(&band(CHANNELS[0], 1, 9, 200), |c| said.push(c));
        watch.on_band(&band(CHANNELS[0], 0, 50, 200), |c| said.push(c));
        assert!(said.is_empty());
        assert_eq!(before, watch.status().collect::<Vec<_>>());
        let stats = watch.stats();
        assert_eq!((stats.used, stats.not_followed, stats.unfit, stats.out_of_order), (10, 2, 2, 2));
        // and the stretch goes on as if they had not come
        watch.on_band(&band(CHANNELS[0], 1, 10, 200), |c| said.push(c));
        assert!(matches!(said[..], [Change::Occupied(_)]));
    }

    #[test]
    fn what_was_shown_stands_through_a_restart_of_the_unit() {
        let mut watch = Watch::<4>::new(TIMES, &CHANNELS).unwrap();
        run(&mut watch, CHANNELS[2], 1, 0, &[0; 7]);
        run(&mut watch, CHANNELS[2], 1, 7, &[200; 3]);
        // the unit starts again: three windows of the old boot do not count in the new
        assert!(run(&mut watch, CHANNELS[2], 2, 0, &[200; 3]).is_empty());
        let said = run(&mut watch, CHANNELS[2], 2, 3, &[200]);
        let Change::Occupied(b) = said[0].1 else { panic!("not occupied") };
        assert_eq!((b.boot, b.since_us, b.after_us), (2, 0, None));
    }
}
