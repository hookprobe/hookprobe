// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! How many senders had an implausible step within one stretch of time.
//!
//! [`verdict`] rules on one pair of reports and leaves the pairing to the
//! caller. A [`Tracker`] does the pairing: it holds each sender's last report, rules on
//! every next one against it, and says with each implausible step how many senders have
//! had one lately ([`Step::Implausible::together`]).
//!
//! One implausible track has many dull causes. Several senders with one inside the same
//! minute is a different observation, and the use-case matrix lists it for ships. It
//! is still only that: **the published work does not let one infer falsification from
//! it**. A receiver fault moves every track at once, and so does a wrong clock here. The
//! wording stays "implausible track", and this module adds a count to it and no cause.
//!
//! # What it holds, and for how long
//!
//! To pair two reports the tracker has to know they are one sender's, so it holds a key
//! for each: whatever the caller hands in as `key`. It can be the identifier a report
//! claims, or a keyed digest of it; this module does nothing with it but compare.
//!
//! - A key and its place are wiped when the sender has not been heard for
//!   [`Setup::forget_after_ms`], or when the table is full and it is the one heard
//!   longest ago.
//! - **No key leaves.** What comes out is a verdict on the report just handed in and a
//!   count. The tracker's `Debug` form prints counts only.
//!
//! # The count is never too high
//!
//! `together` counts the senders still held whose latest implausible step was no longer
//! than [`Setup::together_ms`] ago, the one just ruled on included. A sender that was
//! wiped is not counted, and a sender is counted once however often it jumps. So the
//! count can be under the number of senders that had such a step, when the table was too
//! small or the forgetting too quick, and is never over it.

use crate::{verdict, Limits, Place, Verdict};

/// A position report as it was received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report<const PER_DEGREE: i64> {
    /// What tells this sender's reports from another's. Compared and never handed on.
    pub key: u32,
    pub place: Place<PER_DEGREE>,
    /// When it was received, on the receiver's own clock, milliseconds.
    pub at_ms: u64,
}

/// What the tracker is held to. Nothing here has a default: no receiver was connected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    pub limits: Limits,
    /// Added to the time between two receptions: how far the receiver's clock may be
    /// off over that time. A longer time makes a step less likely to be implausible.
    pub time_slack_ms: u32,
    /// A sender not heard for longer than this is forgotten: its key and place are wiped.
    pub forget_after_ms: u64,
    /// Implausible steps no further back than this are together.
    pub together_ms: u64,
}

/// What a report says of its sender's track.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The first report of a sender, or the first since it was forgotten.
    First,
    /// Nothing says this report and the sender's last cannot both be true.
    Possible { at_least_knots10: u32 },
    /// An implausible track. `together` is the number of senders held whose latest
    /// implausible step was within the set time, this one included: 1 or more.
    Implausible { at_least_knots10: u32, together: u16 },
    /// No verdict: no time is known to have passed since the sender's last report.
    Unknown,
}

/// Why a report was passed over. The first that applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Its place is not on the globe.
    OffGlobe,
    /// It was received before a report already handed in.
    OutOfOrder,
}

/// Running counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Reports ruled on.
    pub reports: u64,
    pub first: u64,
    pub possible: u64,
    pub implausible: u64,
    pub unknown: u64,
    pub off_globe: u64,
    pub out_of_order: u64,
    /// Senders wiped because they had not been heard for the set time.
    pub forgotten: u64,
    /// Senders wiped because the table was full. Each can make a later count too low.
    pub evicted: u64,
    /// The most senders an implausible step was ever counted together with.
    pub most_together: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Held<const PER_DEGREE: i64> {
    key: u32,
    place: Place<PER_DEGREE>,
    at_ms: u64,
    /// The order senders were placed in, to choose between two heard at the same moment.
    placed: u64,
    implausible_at: Option<u64>,
}

/// The last report of up to `N` senders.
#[derive(Clone, PartialEq, Eq)]
pub struct Tracker<const N: usize, const PER_DEGREE: i64> {
    setup: Setup,
    held: [Option<Held<PER_DEGREE>>; N],
    now_ms: u64,
    placed: u64,
    stats: Stats,
}

impl<const N: usize, const PER_DEGREE: i64> core::fmt::Debug for Tracker<N, PER_DEGREE> {
    /// Counts only: the keys and places held are not printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tracker").field("senders", &self.senders()).field("now_ms", &self.now_ms).field("stats", &self.stats).finish()
    }
}

impl<const N: usize, const PER_DEGREE: i64> Tracker<N, PER_DEGREE> {
    /// `None` for a table of no place.
    pub fn new(setup: Setup) -> Option<Self> {
        (N > 0).then_some(Tracker { setup, held: [None; N], now_ms: 0, placed: 0, stats: Stats::default() })
    }

    pub fn setup(&self) -> &Setup {
        &self.setup
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// How many senders are held.
    pub fn senders(&self) -> usize {
        self.held.iter().flatten().count()
    }

    /// How many senders held had an implausible step no longer than the set time before
    /// the last report handed in.
    pub fn together(&self) -> u16 {
        let now = self.now_ms;
        self.held.iter().flatten().filter(|h| h.implausible_at.is_some_and(|at| now - at <= self.setup.together_ms)).count() as u16
    }

    /// One report. A report that is refused changes only its count.
    pub fn report(&mut self, report: &Report<PER_DEGREE>) -> Result<Step, Refused> {
        if !report.place.is_on_globe() {
            self.stats.off_globe += 1;
            return Err(Refused::OffGlobe);
        }
        if report.at_ms < self.now_ms {
            self.stats.out_of_order += 1;
            return Err(Refused::OutOfOrder);
        }
        self.now_ms = report.at_ms;
        self.stats.reports += 1;
        // whoever has not been heard for the set time is forgotten
        for slot in self.held.iter_mut() {
            if slot.is_some_and(|h| report.at_ms - h.at_ms > self.setup.forget_after_ms) {
                *slot = None;
                self.stats.forgotten += 1;
            }
        }
        let Some(held) = self.held.iter_mut().flatten().find(|h| h.key == report.key) else {
            self.place(report);
            self.stats.first += 1;
            return Ok(Step::First);
        };
        let at_most_ms = (report.at_ms - held.at_ms).saturating_add(self.setup.time_slack_ms as u64);
        let ruled = verdict(held.place, report.place, at_most_ms, &self.setup.limits);
        (held.place, held.at_ms) = (report.place, report.at_ms);
        Ok(match ruled {
            Verdict::Possible { at_least_knots10 } => {
                self.stats.possible += 1;
                Step::Possible { at_least_knots10 }
            }
            Verdict::Unknown => {
                self.stats.unknown += 1;
                Step::Unknown
            }
            Verdict::ImplausibleTrack { at_least_knots10 } => {
                held.implausible_at = Some(report.at_ms);
                self.stats.implausible += 1;
                let together = self.together();
                self.stats.most_together = self.stats.most_together.max(together);
                Step::Implausible { at_least_knots10, together }
            }
        })
    }

    /// Puts a sender that is not held into a free place, or into the place of the one
    /// heard longest ago; of two heard at one moment, the one placed first.
    fn place(&mut self, report: &Report<PER_DEGREE>) {
        let free = self.held.iter().position(Option::is_none);
        let slot = free.unwrap_or_else(|| {
            self.stats.evicted += 1;
            let oldest = self.held.iter().flatten().map(|h| (h.at_ms, h.placed)).min();
            self.held.iter().position(|h| h.map(|h| (h.at_ms, h.placed)) == oldest).unwrap_or(0)
        });
        self.held[slot] = Some(Held { key: report.key, place: report.place, at_ms: report.at_ms, placed: self.placed, implausible_at: None });
        self.placed += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ten-thousandths of a minute of arc, as a ship's position report carries them.
    const PER_DEGREE: i64 = 600_000;
    type At = Place<PER_DEGREE>;
    /// No ship of interest makes more than 60 knots; a place is good to 50 m; the clock
    /// to 2 s; a ship silent for ten minutes is forgotten; steps within a minute are together.
    const SETUP: Setup = Setup { limits: Limits { max_knots10: 600, place_error_m: 50 }, time_slack_ms: 2_000, forget_after_ms: 600_000, together_ms: 60_000 };
    /// A harbour mouth, and a place some 110 km north of it.
    const HERE: At = Place { lat: 44 * 600_000, lon: 29 * 600_000 };
    const FAR: At = Place { lat: 45 * 600_000, lon: 29 * 600_000 };

    fn at(key: u32, place: At, second: u64) -> Report<PER_DEGREE> {
        Report { key, place, at_ms: second * 1_000 }
    }
    /// A place a few hundred metres on, for a ship under way.
    fn on(place: At, steps: i32) -> At {
        Place { lat: place.lat + steps * 100, lon: place.lon }
    }

    #[test]
    fn a_ship_under_way_is_possible_and_one_that_jumps_is_an_implausible_track() {
        let mut t = Tracker::<8, PER_DEGREE>::new(SETUP).unwrap();
        assert_eq!(t.report(&at(7, HERE, 0)), Ok(Step::First));
        // 18.5 m a step north: ten steps in ten seconds is some 36 knots
        assert!(matches!(t.report(&at(7, on(HERE, 10), 10)), Ok(Step::Possible { at_least_knots10: 100..=400 })));
        // 110 km in ten seconds
        assert!(matches!(t.report(&at(7, FAR, 20)), Ok(Step::Implausible { at_least_knots10: 100_000.., together: 1 })));
        // and from there it goes on as a ship does: the jump is not held against it
        assert!(matches!(t.report(&at(7, on(FAR, 10), 30)), Ok(Step::Possible { .. })));
        let stats = t.stats();
        assert_eq!((stats.reports, stats.first, stats.possible, stats.implausible, stats.most_together), (4, 1, 2, 1, 1));
    }

    #[test]
    fn senders_that_jump_inside_the_set_time_are_counted_together_and_each_once() {
        let mut t = Tracker::<8, PER_DEGREE>::new(SETUP).unwrap();
        for key in 1..=5 {
            assert_eq!(t.report(&at(key, HERE, 0)), Ok(Step::First));
        }
        // three jump within twenty seconds
        for (i, key) in [1u32, 2, 3].into_iter().enumerate() {
            let step = t.report(&at(key, FAR, 10 + 10 * i as u64)).unwrap();
            assert!(matches!(step, Step::Implausible { together, .. } if together as usize == i + 1), "{step:?}");
        }
        // the first jumps back: still three senders, not four
        assert!(matches!(t.report(&at(1, HERE, 35)), Ok(Step::Implausible { together: 3, .. })));
        // a ship under way does not add to it, and is not told it
        assert!(matches!(t.report(&at(4, on(HERE, 5), 40)), Ok(Step::Possible { .. })));
        assert_eq!(t.together(), 3);
        // at 90 s the third jumped sixty seconds ago, which is not longer than sixty
        assert!(matches!(t.report(&at(5, on(HERE, 5), 90)), Ok(Step::Possible { .. })));
        assert_eq!(t.together(), 2);
        // a second later only the first, which jumped back at 35 s, is within the time
        assert!(matches!(t.report(&at(5, on(HERE, 6), 91)), Ok(Step::Possible { .. })));
        assert_eq!(t.together(), 1);
        // a jump then is together with that one only
        assert!(matches!(t.report(&at(4, FAR, 95)), Ok(Step::Implausible { together: 2, .. })));
        assert_eq!(t.stats().most_together, 3);
    }

    #[test]
    fn a_sender_not_heard_for_the_set_time_is_forgotten_and_begins_again() {
        let mut t = Tracker::<8, PER_DEGREE>::new(SETUP).unwrap();
        t.report(&at(1, HERE, 0)).unwrap();
        t.report(&at(2, HERE, 0)).unwrap();
        // ten minutes exactly is not longer than ten minutes
        assert!(matches!(t.report(&at(1, on(HERE, 1), 600)), Ok(Step::Possible { .. })));
        assert_eq!((t.senders(), t.stats().forgotten), (2, 0));
        // one millisecond more, and the second is gone
        assert!(matches!(t.report(&Report { key: 1, place: on(HERE, 2), at_ms: 600_001 }), Ok(Step::Possible { .. })));
        assert_eq!((t.senders(), t.stats().forgotten), (1, 1));
        // heard again far away, it is a first report and no track at all
        assert_eq!(t.report(&at(2, FAR, 700)), Ok(Step::First));
    }

    #[test]
    fn a_full_table_gives_up_the_sender_heard_longest_ago_and_counts_it() {
        let mut t = Tracker::<3, PER_DEGREE>::new(SETUP).unwrap();
        for (key, second) in [(1u32, 0u64), (2, 1), (3, 2)] {
            t.report(&at(key, HERE, second)).unwrap();
        }
        // the first is heard again, so the second is now the one heard longest ago
        t.report(&at(1, on(HERE, 1), 3)).unwrap();
        assert_eq!(t.report(&at(4, HERE, 4)), Ok(Step::First));
        assert_eq!((t.senders(), t.stats().evicted), (3, 1));
        // the second was given up: far away it is a first report. The first was not.
        assert_eq!(t.report(&at(2, FAR, 5)), Ok(Step::First));
        assert!(matches!(t.report(&at(1, FAR, 6)), Ok(Step::Implausible { together: 1, .. })));
        // of two heard at one moment, the one placed first goes
        let mut t = Tracker::<2, PER_DEGREE>::new(SETUP).unwrap();
        t.report(&at(1, HERE, 0)).unwrap();
        t.report(&at(2, HERE, 0)).unwrap();
        t.report(&at(3, HERE, 0)).unwrap();
        assert_eq!(t.report(&at(1, FAR, 1)), Ok(Step::First));
        // and that goes by when each was placed, not by where in the table it stands
        let mut t = Tracker::<2, PER_DEGREE>::new(SETUP).unwrap();
        for key in 1..=4 {
            t.report(&at(key, HERE, 0)).unwrap();
        }
        // the third took the first's place, so the second was the one placed first when the fourth came
        assert!(matches!(t.report(&at(3, FAR, 1)), Ok(Step::Implausible { together: 1, .. })));
        assert!(matches!(t.report(&at(4, FAR, 1)), Ok(Step::Implausible { together: 2, .. })));
    }

    #[test]
    fn a_sender_that_was_given_up_is_not_counted_so_the_count_is_never_too_high() {
        let mut t = Tracker::<2, PER_DEGREE>::new(SETUP).unwrap();
        t.report(&at(1, HERE, 0)).unwrap();
        t.report(&at(2, HERE, 0)).unwrap();
        assert!(matches!(t.report(&at(1, FAR, 10)), Ok(Step::Implausible { together: 1, .. })));
        assert!(matches!(t.report(&at(2, FAR, 11)), Ok(Step::Implausible { together: 2, .. })));
        // a third sender takes the place of the first, which had jumped
        assert_eq!(t.report(&at(3, HERE, 12)), Ok(Step::First));
        assert_eq!(t.together(), 1);
        // and its own jump is counted with the one still held: two, where three jumped
        assert!(matches!(t.report(&at(3, FAR, 13)), Ok(Step::Implausible { together: 2, .. })));
        assert_eq!(t.stats().evicted, 1);
    }

    #[test]
    fn a_report_that_is_refused_changes_only_its_count() {
        let mut t = Tracker::<4, PER_DEGREE>::new(SETUP).unwrap();
        t.report(&at(1, HERE, 10)).unwrap();
        let before = t.clone();
        let off: At = Place { lat: 91 * 600_000, lon: 0 };
        assert_eq!(t.report(&at(1, off, 20)), Err(Refused::OffGlobe));
        assert_eq!(t.report(&at(1, FAR, 9)), Err(Refused::OutOfOrder));
        // the first that applies
        assert_eq!(t.report(&at(1, off, 9)), Err(Refused::OffGlobe));
        let stats = t.stats();
        assert_eq!((stats.reports, stats.off_globe, stats.out_of_order), (1, 2, 1));
        assert_eq!((t.senders(), t.together()), (before.senders(), before.together()));
        // the report after is ruled on against the one before them
        assert!(matches!(t.report(&at(1, on(HERE, 5), 20)), Ok(Step::Possible { .. })));
    }

    #[test]
    fn two_reports_at_one_moment_have_no_verdict_and_slack_makes_a_step_less_implausible() {
        let mut t = Tracker::<4, PER_DEGREE>::new(Setup { time_slack_ms: 0, ..SETUP }).unwrap();
        t.report(&at(1, HERE, 10)).unwrap();
        assert_eq!(t.report(&at(1, FAR, 10)), Ok(Step::Unknown));
        assert_eq!((t.stats().unknown, t.stats().reports), (1, 2));
        // 370 m in ten seconds is 72 knots: over sixty with no slack, under it with five seconds
        let mut strict = Tracker::<4, PER_DEGREE>::new(Setup { time_slack_ms: 0, limits: Limits { max_knots10: 600, place_error_m: 0 }, ..SETUP }).unwrap();
        let mut slack = Tracker::<4, PER_DEGREE>::new(Setup { time_slack_ms: 5_000, limits: Limits { max_knots10: 600, place_error_m: 0 }, ..SETUP }).unwrap();
        for t in [&mut strict, &mut slack] {
            t.report(&at(1, HERE, 0)).unwrap();
        }
        assert!(matches!(strict.report(&at(1, on(HERE, 20), 10)), Ok(Step::Implausible { .. })));
        assert!(matches!(slack.report(&at(1, on(HERE, 20), 10)), Ok(Step::Possible { .. })));
    }

    #[test]
    fn senders_whose_keys_differ_in_one_bit_are_two_senders() {
        for bit in 0..32 {
            let mut t = Tracker::<4, PER_DEGREE>::new(SETUP).unwrap();
            assert_eq!(t.report(&at(0x5A5A_5A5A, HERE, 0)), Ok(Step::First));
            // far away ten seconds later: another sender's first report, not this one's jump
            assert_eq!(t.report(&at(0x5A5A_5A5A ^ 1 << bit, FAR, 10)), Ok(Step::First), "bit {bit}");
            assert_eq!(t.senders(), 2);
        }
    }

    #[test]
    fn no_key_is_printed_and_a_table_of_no_place_is_refused() {
        assert!(Tracker::<0, PER_DEGREE>::new(SETUP).is_none());
        let mut t = Tracker::<4, PER_DEGREE>::new(SETUP).unwrap();
        t.report(&at(0xDEAD_BEEF, HERE, 0)).unwrap();
        t.report(&at(3_735_928_559, on(HERE, 1), 1)).unwrap();
        let printed = format!("{t:?} {:?}", t.stats());
        assert!(printed.contains("senders: 1"), "{printed}");
        for hidden in ["3735928559", "deadbeef", "DEADBEEF", &HERE.lat.to_string(), &HERE.lon.to_string()] {
            assert!(!printed.contains(hidden), "{printed}");
        }
    }
}
