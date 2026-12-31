// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Whether a channel that was quiet has become occupied and stayed so, and the other
//! way round.
//!
//! A [`Share`] is one window's figure for one channel: when the window began, how long
//! it was, and what share of the samples taken on the channel were at or above the
//! level. A [`Follow`] is handed the shares of the sixteen channels, window after
//! window, and keeps for each channel what the shares have shown:
//!
//! - A share at or above [`Times::busy_pm`] is **occupied**. One at or below
//!   [`Times::quiet_pm`] is **quiet**. One between the two is neither.
//! - Shares of one channel that follow each other with no more than
//!   [`Times::max_gap_us`] between them, in one boot of whatever measured them, make a
//!   stretch. A share that is neither ends a stretch.
//! - Nothing is known of a channel until a stretch of one kind is longer than its time:
//!   [`Times::hold_us`] for occupied, [`Times::clear_us`] for quiet. That first stretch
//!   is not a change, and nothing is said of it. [`Follow::status`] holds it.
//! - After that, a stretch of the other kind longer than its time is a change:
//!   [`Change::Occupied`] or [`Change::Quiet`], each with the start of its stretch.
//!   Until then what was shown stands, through a silence and through a restart: nothing
//!   has shown otherwise.
//!
//! A window in which a channel got no figure has no share, and is not handed in. It
//! says nothing for or against; a silence longer than the gap ends a stretch.
//!
//! # What this is not
//!
//! - **Not a network.** A network that starts on a channel would show as a change to
//!   occupied, and so would anything else that puts energy there. No frame is read, so
//!   there is nothing here that could tell them apart, and this module has no word for
//!   what was on the channel.
//! - **Not a condition and not an alert.** The evidence schema's list of operational
//!   conditions is closed and has none for this. A change is a fact about measurements
//!   that a rule could use; rules and records belong to the kernel's rule path.
//! - **Not a threshold anybody measured.** The two shares and the three times are the
//!   set-up's. There is no default.
//! - **Not a share of time.** A share is of samples, as the meter counted them.

use crate::{centre_khz, Window, CHANNELS, FIRST};

/// One window's figure for one channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Share {
    pub channel: u8,
    /// The boot of whatever measured it. Its clock starts again with each.
    pub boot: u32,
    /// When the window began on that clock, and how long it was, microseconds.
    pub start_us: u64,
    pub span_us: u32,
    /// Samples at or above the level, per mille of the samples taken on the channel.
    pub occupancy_pm: u16,
}

impl Window {
    /// The share of each channel that has figures in this window, in channel order.
    pub fn shares(&self, boot: u32) -> impl Iterator<Item = Share> + '_ {
        (FIRST..).zip(self.channels.iter()).filter_map(move |(channel, heard)| {
            let figures = heard.figures?;
            Some(Share { channel, boot, start_us: self.start_us, span_us: self.span_us, occupancy_pm: figures.occupancy_pm })
        })
    }
}

/// The shares and the times of the rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Times {
    /// A share at or above this is occupied, per mille.
    pub busy_pm: u16,
    /// A share at or below this is quiet. Below `busy_pm`.
    pub quiet_pm: u16,
    /// Occupied for longer than this, and the channel is said to be occupied.
    pub hold_us: u64,
    /// Quiet for longer than this, and it is said to be quiet.
    pub clear_us: u64,
    /// Two shares further apart than this are not one stretch.
    pub max_gap_us: u64,
}

impl Times {
    /// Whether the two shares are in order and no more than the whole.
    pub fn fit(&self) -> bool {
        self.quiet_pm < self.busy_pm && self.busy_pm <= 1_000
    }
}

/// What a share shows of its channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Quiet,
    Occupied,
}

/// A channel that was quiet has been occupied, or one that was occupied has been quiet,
/// for longer than the set time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Became {
    pub channel: u8,
    /// The boot the stretch was in.
    pub boot: u32,
    /// The start of the first window of the stretch.
    pub since_us: u64,
    /// The start of the window that made the stretch long enough, and its share.
    pub at_us: u64,
    pub occupancy_pm: u16,
    /// From the start of the stretch that showed what stood before to the start of this
    /// one. `None` when the boot is another: the clock is too.
    pub after_us: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// Why a share was passed over. The first that applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Not one of the sixteen channels.
    NoSuchChannel,
    /// A window of no length, or a share above the whole.
    Unfit,
    /// It began before the share before it ended, or came from an older boot.
    OutOfOrder,
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// Shares used.
    pub shares: u64,
    pub no_such_channel: u64,
    pub unfit: u64,
    pub out_of_order: u64,
    /// Shares used that were neither occupied nor quiet.
    pub between: u64,
    /// Channels whose first stretch showed them quiet, and occupied.
    pub first_quiet: u64,
    pub first_occupied: u64,
    pub occupied: u64,
    pub quiet: u64,
}

/// What is known of one channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub channel: u8,
    /// What the shares have shown, with the boot and the start of the stretch that
    /// showed it. `None` until a first stretch was long enough.
    pub shown: Option<(Kind, u32, u64)>,
    /// The boot and the end of the last share used. What was shown says nothing of how
    /// lately the channel was looked at; this does.
    pub last_share: Option<(u32, u64)>,
}

/// What one share moved: a first stretch that was long enough, or a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moved {
    pub kind: Kind,
    /// The start of the first window of the stretch.
    pub since_us: u64,
    /// The boot and the start of the stretch that showed what stood before. `None` for a
    /// first stretch, which is not a change.
    pub before: Option<(u32, u64)>,
}

/// What the shares of one thing have shown: a channel here, a band a sensor unit reports
/// elsewhere. [`Follow`] is sixteen of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Track {
    shown: Option<(Kind, u32, u64)>,
    /// The stretch in progress: its kind and where it began.
    run: Option<(Kind, u64)>,
    last: Option<(u32, u64)>,
}

impl Track {
    /// What the shares have shown, with the boot and the start of the stretch that showed it.
    pub fn shown(&self) -> Option<(Kind, u32, u64)> {
        self.shown
    }

    /// The boot and the end of the last share used.
    pub fn last_share(&self) -> Option<(u32, u64)> {
        self.last
    }

    /// One share: what it showed (`None` for one between the two shares), and what that
    /// moved. Refused as [`Refused::Unfit`] or [`Refused::OutOfOrder`], and then nothing
    /// has changed.
    pub fn share(&mut self, times: &Times, boot: u32, start_us: u64, span_us: u32, occupancy_pm: u16) -> Result<(Option<Kind>, Option<Moved>), Refused> {
        if span_us == 0 || occupancy_pm > 1_000 {
            return Err(Refused::Unfit);
        }
        // Within a boot the shares follow each other on its clock.
        let follows = match self.last {
            Some((last, until)) if last == boot => start_us >= until,
            Some((last, _)) => boot > last,
            None => true,
        };
        if !follows {
            return Err(Refused::OutOfOrder);
        }
        let until_us = start_us.saturating_add(span_us as u64);
        let joins = self.last.is_some_and(|(last, until)| last == boot && start_us - until <= times.max_gap_us);
        self.last = Some((boot, until_us));

        let kind = if occupancy_pm >= times.busy_pm {
            Kind::Occupied
        } else if occupancy_pm <= times.quiet_pm {
            Kind::Quiet
        } else {
            self.run = None;
            return Ok((None, None));
        };
        // What moves what is said: either kind while nothing is known, the other kind
        // after. A share of the kind that already stands ends a stretch of the other.
        if self.shown.is_some_and(|(shown, ..)| shown == kind) {
            self.run = None;
            return Ok((Some(kind), None));
        }
        let from = match self.run {
            Some((of, from)) if joins && of == kind => from,
            _ => start_us,
        };
        self.run = Some((kind, from));
        let longer_than = match kind {
            Kind::Occupied => times.hold_us,
            Kind::Quiet => times.clear_us,
        };
        if until_us - from <= longer_than {
            return Ok((Some(kind), None));
        }
        let before = self.shown.replace((kind, boot, from));
        self.run = None;
        Ok((Some(kind), Some(Moved { kind, since_us: from, before: before.map(|(_, boot, since)| (boot, since)) })))
    }
}

/// The sixteen channels.
#[derive(Debug, Clone)]
pub struct Follow {
    times: Times,
    tracks: [Track; CHANNELS],
    stats: Stats,
}

impl Follow {
    /// `None` when the two shares are not in order ([`Times::fit`]).
    pub fn new(times: Times) -> Option<Follow> {
        times.fit().then_some(Follow { times, tracks: [Track::default(); CHANNELS], stats: Stats::default() })
    }

    pub fn times(&self) -> Times {
        self.times
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// What is known of each channel, in channel order.
    pub fn status(&self) -> impl Iterator<Item = Status> + '_ {
        (FIRST..).zip(self.tracks.iter()).map(|(channel, t)| Status { channel, shown: t.shown(), last_share: t.last_share() })
    }

    /// One share. `Ok(Some(_))` when it changes what is said of its channel. A share
    /// that is refused changes only its count.
    pub fn share(&mut self, share: &Share) -> Result<Option<Change>, Refused> {
        if centre_khz(share.channel).is_none() {
            self.stats.no_such_channel += 1;
            return Err(Refused::NoSuchChannel);
        }
        let track = &mut self.tracks[(share.channel - FIRST) as usize];
        let (kind, moved) = match track.share(&self.times, share.boot, share.start_us, share.span_us, share.occupancy_pm) {
            Ok(shown) => shown,
            Err(why) => {
                match why {
                    Refused::OutOfOrder => self.stats.out_of_order += 1,
                    _ => self.stats.unfit += 1,
                }
                return Err(why);
            }
        };
        self.stats.shares += 1;
        self.stats.between += kind.is_none() as u64;
        let Some(moved) = moved else { return Ok(None) };
        let Some((boot, since)) = moved.before else {
            match moved.kind {
                Kind::Quiet => self.stats.first_quiet += 1,
                Kind::Occupied => self.stats.first_occupied += 1,
            }
            return Ok(None);
        };
        let became = Became {
            channel: share.channel,
            boot: share.boot,
            since_us: moved.since_us,
            at_us: share.start_us,
            occupancy_pm: share.occupancy_pm,
            after_us: (boot == share.boot).then(|| moved.since_us.saturating_sub(since)),
        };
        Ok(Some(match moved.kind {
            Kind::Occupied => {
                self.stats.occupied += 1;
                Change::Occupied(became)
            }
            Kind::Quiet => {
                self.stats.quiet += 1;
                Change::Quiet(became)
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: u64 = 1_000;
    /// Occupied from a quarter of the samples, quiet up to a twentieth. Occupied for
    /// longer than 3 s, quiet for longer than 5 s; windows of a second, and one that is
    /// missing is passed over.
    const TIMES: Times = Times { busy_pm: 250, quiet_pm: 50, hold_us: 3_000 * MS, clear_us: 5_000 * MS, max_gap_us: 1_500 * MS };

    fn at(channel: u8, second: u64, occupancy_pm: u16) -> Share {
        Share { channel, boot: 1, start_us: second * 1_000 * MS, span_us: 1_000_000, occupancy_pm }
    }

    /// Hands in one share a second for `channel` and gives back what was said, with the
    /// second it was said in.
    fn run(follow: &mut Follow, channel: u8, from: u64, shares: &[u16]) -> Vec<(u64, Change)> {
        let mut said = Vec::new();
        for (i, pm) in shares.iter().enumerate() {
            if let Some(change) = follow.share(&at(channel, from + i as u64, *pm)).unwrap() {
                said.push((from + i as u64, change));
            }
        }
        said
    }

    #[test]
    fn the_two_shares_must_be_in_order() {
        assert!(Follow::new(TIMES).is_some());
        assert!(Follow::new(Times { quiet_pm: 250, ..TIMES }).is_none());
        assert!(Follow::new(Times { busy_pm: 1_001, ..TIMES }).is_none());
        assert!(Follow::new(Times { busy_pm: 1_000, quiet_pm: 0, ..TIMES }).is_some());
    }

    #[test]
    fn a_channel_that_was_quiet_and_is_then_occupied_is_said_once() {
        let mut follow = Follow::new(TIMES).unwrap();
        // six seconds quiet: longer than five after the sixth, and that is not a change
        assert!(run(&mut follow, 15, 0, &[0, 10, 50, 0, 0, 0]).is_empty());
        assert_eq!(follow.status().nth(4).unwrap().shown, Some((Kind::Quiet, 1, 0)));
        assert_eq!(follow.stats().first_quiet, 1);
        // then occupied: three seconds are not longer than three, four are
        let said = run(&mut follow, 15, 6, &[400, 250, 1_000, 300, 900, 900]);
        assert_eq!(said.len(), 1);
        let (second, Change::Occupied(b)) = said[0] else { panic!("not occupied") };
        assert_eq!((second, b.channel, b.since_us, b.at_us, b.occupancy_pm, b.after_us), (9, 15, 6_000 * MS, 9_000 * MS, 300, Some(6_000 * MS)));
        assert_eq!(follow.status().nth(4).unwrap().shown, Some((Kind::Occupied, 1, 6_000 * MS)));
        // and no other channel has anything said of it
        assert!(follow.status().filter(|s| s.channel != 15).all(|s| s.shown.is_none() && s.last_share.is_none()));
    }

    #[test]
    fn a_channel_first_seen_occupied_is_not_a_change() {
        let mut follow = Follow::new(TIMES).unwrap();
        assert!(run(&mut follow, 20, 0, &[900; 10]).is_empty());
        assert_eq!((follow.stats().first_occupied, follow.stats().occupied), (1, 0));
        assert_eq!(follow.status().nth(9).unwrap().shown, Some((Kind::Occupied, 1, 0)));
        // it goes quiet: that is one
        let said = run(&mut follow, 20, 10, &[0; 6]);
        assert_eq!(said.len(), 1);
        let (second, Change::Quiet(b)) = said[0] else { panic!("not quiet") };
        assert_eq!((second, b.since_us, b.after_us), (15, 10_000 * MS, Some(10_000 * MS)));
    }

    #[test]
    fn a_share_between_the_two_ends_a_stretch() {
        let mut follow = Follow::new(TIMES).unwrap();
        run(&mut follow, 11, 0, &[0; 6]);
        // three occupied, one between, three occupied: no stretch is longer than three
        assert!(run(&mut follow, 11, 6, &[300, 300, 300, 100, 300, 300, 300]).is_empty());
        assert_eq!(follow.stats().between, 1);
        // a quiet one ends it too
        assert!(run(&mut follow, 11, 13, &[0, 300, 300, 300]).is_empty());
        // the fourth in a row says it, from where that stretch began
        let said = run(&mut follow, 11, 17, &[300]);
        assert_eq!(said[0].1.became().since_us, 14_000 * MS);
    }

    #[test]
    fn a_silence_longer_than_the_gap_ends_a_stretch_and_a_shorter_one_does_not() {
        let mut follow = Follow::new(TIMES).unwrap();
        run(&mut follow, 12, 0, &[0; 6]);
        // seconds 6 and 7, nothing in second 8, then 9 and 10: one stretch of five
        run(&mut follow, 12, 6, &[300, 300]);
        let said = run(&mut follow, 12, 9, &[300, 300]);
        assert_eq!(said[0].1.became().since_us, 6_000 * MS);

        let mut follow = Follow::new(TIMES).unwrap();
        run(&mut follow, 12, 0, &[0; 6]);
        // nothing in seconds 8 and 9: two stretches of two and three
        run(&mut follow, 12, 6, &[300, 300]);
        assert!(run(&mut follow, 12, 10, &[300, 300, 300]).is_empty());
        let said = run(&mut follow, 12, 13, &[300]);
        assert_eq!(said[0].1.became().since_us, 10_000 * MS);
    }

    #[test]
    fn what_was_shown_stands_through_a_restart_and_a_stretch_does_not() {
        let mut follow = Follow::new(TIMES).unwrap();
        run(&mut follow, 13, 0, &[0; 6]);
        run(&mut follow, 13, 6, &[300, 300, 300]);
        // a new boot: its clock begins again, and the stretch does too
        let again = |second: u64, pm: u16| Share { boot: 2, ..at(13, second, pm) };
        for second in 0..3 {
            assert_eq!(follow.share(&again(second, 300)), Ok(None));
        }
        let Ok(Some(Change::Occupied(b))) = follow.share(&again(3, 300)) else { panic!("nothing said") };
        // how long after is not known across two clocks
        assert_eq!((b.boot, b.since_us, b.after_us), (2, 0, None));
        // a share of the boot before is out of order
        assert_eq!(follow.share(&at(13, 100, 300)), Err(Refused::OutOfOrder));
    }

    #[test]
    fn a_share_that_is_refused_changes_nothing_but_its_count() {
        let mut follow = Follow::new(TIMES).unwrap();
        run(&mut follow, 14, 0, &[0; 6]);
        run(&mut follow, 14, 6, &[300, 300, 300]);
        let before: Vec<Status> = follow.status().collect();
        assert_eq!(follow.share(&at(10, 9, 300)), Err(Refused::NoSuchChannel));
        assert_eq!(follow.share(&at(27, 9, 300)), Err(Refused::NoSuchChannel));
        assert_eq!(follow.share(&at(14, 9, 1_001)), Err(Refused::Unfit));
        assert_eq!(follow.share(&Share { span_us: 0, ..at(14, 9, 300) }), Err(Refused::Unfit));
        assert_eq!(follow.share(&at(14, 8, 300)), Err(Refused::OutOfOrder));
        // the first that applies: no such channel before a share above the whole
        assert_eq!(follow.share(&at(27, 9, 1_001)), Err(Refused::NoSuchChannel));
        assert_eq!(before, follow.status().collect::<Vec<_>>());
        let stats = follow.stats();
        assert_eq!((stats.shares, stats.no_such_channel, stats.unfit, stats.out_of_order), (9, 3, 2, 1));
        // and the stretch goes on as if they had not come
        assert!(matches!(follow.share(&at(14, 9, 300)), Ok(Some(Change::Occupied(_)))));
    }

    #[test]
    fn a_window_gives_a_share_for_each_channel_with_figures_and_for_no_other() {
        use crate::{Meter, Reading, Setup};
        use sensor_ingest::Unit;
        let setup = Setup { window_us: 1_000_000, max_dwell_us: 20_000, level_cdb: -8_500, min_covered_pm: 10, min_samples: 16, width_khz: 2_000, unit: Unit::CentiDbm, uncertainty_cdb: 300 };
        let mut meter = Meter::new(setup).unwrap();
        // channel 12 is busy a quarter of the time, 13 never; 14 is listened to once, too little
        let mut now = 0u64;
        for round in 0..4 {
            for (channel, above) in [(12u8, 25u16), (13, 0)] {
                let reading = Reading { channel, start_us: now, dwell_us: 10_000, samples: 100, above, lowest_cdb: -9_500, mean_cdb: -9_000, highest_cdb: if above > 0 { -7_000 } else { -8_600 } };
                assert_eq!(meter.reading(&reading), Ok(None));
                now += 10_000;
            }
            if round == 0 {
                let thin = Reading { channel: 14, start_us: now, dwell_us: 1_000, samples: 8, above: 0, lowest_cdb: -9_500, mean_cdb: -9_000, highest_cdb: -8_600 };
                assert_eq!(meter.reading(&thin), Ok(None));
                now += 1_000;
            }
        }
        let window = meter.close(1_000_000).unwrap();
        let shares: Vec<Share> = window.shares(7).collect();
        assert_eq!(
            shares,
            [
                Share { channel: 12, boot: 7, start_us: 0, span_us: 1_000_000, occupancy_pm: 250 },
                Share { channel: 13, boot: 7, start_us: 0, span_us: 1_000_000, occupancy_pm: 0 },
            ]
        );
        // each is what the aggregate of its channel says
        for share in shares {
            let Detail::Aggregate { occupancy_pm, .. } = window.aggregate(share.channel).unwrap().detail else { panic!("not an aggregate") };
            assert_eq!(occupancy_pm, share.occupancy_pm);
        }
        assert!(window.heard(14).unwrap().figures.is_none());
    }

    use sensor_ingest::Detail;

    #[test]
    fn the_changes_are_counted_and_the_last_share_is_known() {
        let mut follow = Follow::new(TIMES).unwrap();
        assert_eq!(follow.status().map(|s| s.last_share).collect::<Vec<_>>(), [None; CHANNELS]);
        let mut from = 0;
        for shares in [[0u16; 10], [500; 10], [0; 10], [500; 10], [0; 10]] {
            run(&mut follow, 15, from, &shares);
            from += 10;
        }
        let stats = follow.stats();
        assert_eq!((stats.first_quiet, stats.first_occupied, stats.occupied, stats.quiet), (1, 0, 2, 2));
        for status in follow.status() {
            assert_eq!(status.last_share, (status.channel == 15).then_some((1, 50_000 * MS)));
        }
    }
}
