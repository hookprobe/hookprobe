// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Whether a band's noise floor has been outside its calibrated range for longer than a
//! set time: the fact behind the one operational condition that is about the radio
//! environment, OP-12, "reception degraded in band X".
//!
//! A sensor unit reports the noise floor of a band as an observation ([`Floor`]). A
//! [`Watch`] holds, for each band and gain state it is given, the range the floor was
//! calibrated to lie in, and follows the readings:
//!
//! - A reading is **outside** when the floor is above the range, or below it, by more
//!   than the reading's own measurement uncertainty. It is **inside** when it lies in
//!   the range with the uncertainty to spare on both sides. A reading that could be
//!   either is neither.
//! - Readings that follow each other with no more than [`Config::max_gap_us`] between
//!   them, in one boot of the unit, make a stretch. When a stretch of outside readings
//!   is longer than [`Config::hold_us`], the band's reception is said to be degraded
//!   ([`Change::Degraded`]), from the start of that stretch.
//! - It is said to be so no longer ([`Change::Restored`]) when a stretch of inside
//!   readings is longer than [`Config::clear_us`]. Until then the fact stands, through
//!   a silence and through a restart of the unit: nothing has shown otherwise.
//!
//! `spectrum-ingest` reports the same fact for spectra a node reads itself. This module
//! is for readings that crossed a link: they can be missing, thin or out of order.
//!
//! Below the range is outside too. A floor that drops is a receiver that hears less:
//! an antenna that came off, a stage that failed.
//!
//! # What this is not
//!
//! - **Not a cause.** It states that the floor was outside the range and for how long.
//!   The condition's wording is fixed by the evidence schema and names no source and no
//!   actor; this module has no word for either ([`CONDITION`] is the only name it uses).
//! - **Not the alert.** It reports a change. Raising the operational alert, and writing
//!   any record, belongs to the kernel's rule path.
//! - **Not a calibration.** The ranges and the times are the set-up's. There is no
//!   default: no receiver has been calibrated.
//! - **Not an estimate of the floor.** How a unit arrives at the floor it reports is the
//!   unit's business, and so is how fast that figure follows a change.

use crate::{Floor, Stamp, Unit};
use sensor_ingest::Op;

/// The condition of the schema's closed list this module finds the fact for.
pub const CONDITION: Op = Op::ReceptionDegraded;

/// The range a band's noise floor was calibrated to lie in, at one gain state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    /// The band, as the unit's floor readings name it.
    pub centre_khz: u32,
    pub width_khz: u32,
    pub gain: u8,
    pub unit: Unit,
    /// Both ends are in the range, hundredths of a dB.
    pub low_cdb: i16,
    pub high_cdb: i16,
}

impl Range {
    fn is_for(&self, f: &Floor) -> bool {
        (self.centre_khz, self.width_khz, self.gain, self.unit) == (f.centre_khz, f.width_khz, f.gain, f.unit)
    }
}

/// The times of the rule. The schema says "for longer than a set time" and sets none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Outside for longer than this, and reception is said to be degraded.
    pub hold_us: u64,
    /// Inside for longer than this, and it is said to be so no longer.
    pub clear_us: u64,
    /// Two readings further apart than this are not one stretch.
    pub max_gap_us: u64,
    /// A reading from less of its window than this, per mille, says nothing.
    pub min_covered_pm: u16,
}

/// Which way the floor left the range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Below,
    Above,
}

/// The floor of a band was outside its range for longer than the set time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Degraded {
    pub range: Range,
    /// The boot of the unit the stretch was in.
    pub boot: u32,
    /// Where the floor was in the reading that made the stretch long enough.
    pub side: Side,
    pub floor_cdb: i16,
    pub uncertainty_cdb: u16,
    /// The start of the first reading of the stretch.
    pub since: Stamp,
    /// The start of the reading that made the stretch long enough.
    pub at: Stamp,
}

/// The floor of a band was inside its range again for longer than the set time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Restored {
    pub range: Range,
    pub boot: u32,
    pub floor_cdb: i16,
    /// The start of the first reading of the stretch inside the range.
    pub since: Stamp,
    /// The start of the reading that made that stretch long enough.
    pub at: Stamp,
    /// From the start of the stretch outside to the start of the stretch inside, on the
    /// unit's clock. `None` when the unit started again in between: its clock did too.
    pub lasted_us: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // a value handed to a sink once
pub enum Change {
    Degraded(Degraded),
    Restored(Restored),
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub readings: u64,
    /// Readings of a band, gain state or unit of power no range was given for.
    pub no_range: u64,
    /// Readings from too little of their window.
    pub thin: u64,
    /// Readings that began before the one before them ended, or came from an older boot.
    pub out_of_order: u64,
    /// Readings that could be inside or outside.
    pub unsure: u64,
    pub degraded: u64,
    pub restored: u64,
}

/// A stretch of readings of one kind.
#[derive(Debug, Clone, Copy)]
struct Run {
    from: Stamp,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    range: Range,
    /// The boot and the start of the stretch that showed reception degraded.
    since: Option<(u32, Stamp)>,
    /// The stretch in progress: outside readings while not degraded, inside ones while degraded.
    run: Option<Run>,
    /// The boot and the end of the last reading used.
    last: Option<(u32, u64)>,
}

/// What a [`Watch`] knows of one range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub range: Range,
    /// The boot and the start of the stretch that showed reception degraded, while it stands.
    pub degraded_since: Option<(u32, Stamp)>,
    /// The boot and the end, on the unit's clock, of the last reading used. A fact that
    /// stands says nothing of how lately it was looked at; this does.
    pub last_reading: Option<(u32, u64)>,
}

/// One sensor's bands, at most `B` ranges.
#[derive(Debug, Clone)]
pub struct Watch<const B: usize> {
    cfg: Config,
    slots: [Option<Slot>; B],
    stats: Stats,
}

impl<const B: usize> Watch<B> {
    /// `None` for no range or more than `B`, a range with no band or whose ends are the
    /// wrong way round, two ranges for one band, gain state and unit of power, or a share
    /// above 1,000 per mille.
    pub fn new(cfg: Config, ranges: &[Range]) -> Option<Self> {
        if ranges.is_empty() || ranges.len() > B || cfg.min_covered_pm > 1000 {
            return None;
        }
        let mut slots = [None; B];
        for (i, r) in ranges.iter().enumerate() {
            let same = |o: &Range| (o.centre_khz, o.width_khz, o.gain, o.unit) == (r.centre_khz, r.width_khz, r.gain, r.unit);
            if r.centre_khz == 0 || r.width_khz == 0 || r.low_cdb > r.high_cdb || ranges[..i].iter().any(same) {
                return None;
            }
            slots[i] = Some(Slot { range: *r, since: None, run: None, last: None });
        }
        Some(Watch { cfg, slots, stats: Stats::default() })
    }

    pub fn config(&self) -> Config {
        self.cfg
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// What is known of each range, in the order they were given.
    pub fn status(&self) -> impl Iterator<Item = Status> + '_ {
        self.slots.iter().flatten().map(|s| Status { range: s.range, degraded_since: s.since, last_reading: s.last })
    }

    /// One floor reading. `sink` is called if it changes what is said of its band.
    pub fn on_floor(&mut self, f: &Floor, mut sink: impl FnMut(Change)) {
        self.stats.readings += 1;
        let Some(slot) = self.slots.iter_mut().flatten().find(|s| s.range.is_for(f)) else {
            self.stats.no_range += 1;
            return;
        };
        if f.covered_pm < self.cfg.min_covered_pm {
            self.stats.thin += 1;
            return;
        }
        let from_us = f.stamp.mono_us;
        let until_us = from_us.saturating_add(f.window_us as u64);
        // Within a boot the readings of a band follow each other on the unit's clock.
        let follows = match slot.last {
            Some((boot, until)) if boot == f.boot => from_us >= until,
            Some((boot, _)) => f.boot > boot,
            None => true,
        };
        if !follows {
            self.stats.out_of_order += 1;
            return;
        }
        let joins = slot.last.is_some_and(|(boot, until)| boot == f.boot && from_us - until <= self.cfg.max_gap_us);
        slot.last = Some((f.boot, until_us));

        let (floor, by) = (f.floor_cdb as i32, f.uncertainty_cdb as i32);
        let (low, high) = (slot.range.low_cdb as i32, slot.range.high_cdb as i32);
        let side = if floor - by > high {
            Some(Side::Above)
        } else if floor + by < low {
            Some(Side::Below)
        } else {
            None
        };
        let inside = floor - by >= low && floor + by <= high;
        if side.is_none() && !inside {
            self.stats.unsure += 1;
        }
        // The readings that move what is said: outside ones while reception is not said
        // to be degraded, inside ones while it is. Any other ends the stretch.
        let moves = if slot.since.is_none() { side.is_some() } else { inside };
        if !moves {
            slot.run = None;
            return;
        }
        let run = match slot.run {
            Some(run) if joins => run,
            _ => Run { from: f.stamp },
        };
        slot.run = Some(run);
        let length = until_us.saturating_sub(run.from.mono_us);
        match (slot.since, side) {
            (None, Some(side)) if length > self.cfg.hold_us => {
                slot.since = Some((f.boot, run.from));
                slot.run = None;
                self.stats.degraded += 1;
                sink(Change::Degraded(Degraded {
                    range: slot.range,
                    boot: f.boot,
                    side,
                    floor_cdb: f.floor_cdb,
                    uncertainty_cdb: f.uncertainty_cdb,
                    since: run.from,
                    at: f.stamp,
                }));
            }
            (Some((boot, since)), _) if length > self.cfg.clear_us => {
                slot.since = None;
                slot.run = None;
                self.stats.restored += 1;
                sink(Change::Restored(Restored {
                    range: slot.range,
                    boot: f.boot,
                    floor_cdb: f.floor_cdb,
                    since: run.from,
                    at: f.stamp,
                    lasted_us: (boot == f.boot).then(|| run.from.mono_us.saturating_sub(since.mono_us)),
                }));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Source;

    const MS: u64 = 1_000;
    /// A band at one gain state: the floor belongs between -110 and -95 dBFS.
    const BAND: Range = Range { centre_khz: 868_300, width_khz: 600, gain: 1, unit: Unit::CentiDbfs, low_cdb: -11_000, high_cdb: -9_500 };
    /// Outside for longer than 300 ms, inside for longer than 500 ms; readings at most
    /// 150 ms apart, from at least half their window.
    const TIMES: Config = Config { hold_us: 300 * MS, clear_us: 500 * MS, max_gap_us: 150 * MS, min_covered_pm: 500 };
    const NORMAL: i16 = -10_400;
    const RAISED: i16 = -8_000;
    const DEAD: i16 = -12_500;

    fn at(mono_us: u64) -> Stamp {
        Stamp { mono_us, wall_us: Some(1_800_000_000_000_000u64.saturating_add(mono_us)), uncertainty_us: 4_000, source: Source::Sntp }
    }

    /// A reading over 100 ms from `t_ms` of the unit's clock, sure to within 1 dB.
    fn reading(boot: u32, t_ms: u64, floor_cdb: i16) -> Floor {
        Floor {
            boot,
            centre_khz: BAND.centre_khz,
            width_khz: BAND.width_khz,
            window_us: 100_000,
            floor_cdb,
            covered_pm: 1_000,
            unit: BAND.unit,
            gain: BAND.gain,
            uncertainty_cdb: 100,
            stamp: at(t_ms * MS),
        }
    }

    fn watch() -> Watch<4> {
        Watch::new(TIMES, &[BAND]).unwrap()
    }

    fn feed<const B: usize>(w: &mut Watch<B>, readings: &[Floor]) -> Vec<Change> {
        let mut out = Vec::new();
        for f in readings {
            w.on_floor(f, |c| out.push(c));
        }
        out
    }

    /// Readings every 100 ms from `from_ms`, one for each floor.
    fn every_100ms(boot: u32, from_ms: u64, floors: &[i16]) -> Vec<Floor> {
        floors.iter().enumerate().map(|(i, f)| reading(boot, from_ms + i as u64 * 100, *f)).collect()
    }

    /// What was said, as (degraded?, since ms, at ms).
    fn said(changes: &[Change]) -> Vec<(bool, u64, u64)> {
        changes
            .iter()
            .map(|c| match c {
                Change::Degraded(d) => (true, d.since.mono_us / MS, d.at.mono_us / MS),
                Change::Restored(r) => (false, r.since.mono_us / MS, r.at.mono_us / MS),
            })
            .collect()
    }

    #[test]
    fn a_setup_that_cannot_work_is_refused() {
        let new = |cfg: Config, ranges: &[Range]| Watch::<2>::new(cfg, ranges).is_some();
        assert!(new(TIMES, &[BAND]));
        assert!(!new(TIMES, &[]), "nothing to watch");
        let other = Range { centre_khz: 2_441_750, ..BAND };
        assert!(new(TIMES, &[BAND, other]) && !new(TIMES, &[BAND, other, Range { gain: 2, ..BAND }]), "more ranges than places");
        assert!(!new(TIMES, &[Range { centre_khz: 0, ..BAND }]) && !new(TIMES, &[Range { width_khz: 0, ..BAND }]));
        assert!(!new(TIMES, &[Range { low_cdb: -9_499, ..BAND }]), "the ends the wrong way round");
        assert!(new(TIMES, &[Range { low_cdb: -9_500, ..BAND }]), "a range of one value is a range");
        assert!(!new(TIMES, &[BAND, Range { low_cdb: -12_000, ..BAND }]), "two ranges for one band, gain state and unit");
        // the same band at another gain state, or in another unit of power, is another range
        assert!(new(TIMES, &[BAND, Range { gain: 2, ..BAND }]) && new(TIMES, &[BAND, Range { unit: Unit::CentiDbm, ..BAND }]));
        assert!(!new(Config { min_covered_pm: 1_001, ..TIMES }, &[BAND]) && new(Config { min_covered_pm: 1_000, ..TIMES }, &[BAND]));
        assert!(Watch::<0>::new(TIMES, &[]).is_none());
    }

    #[test]
    fn the_condition_is_the_schemas_and_the_module_names_no_cause() {
        assert_eq!((CONDITION.id(), CONDITION.name()), (12, "reception degraded"));
        // what a change says, in full: a range, a side, figures and moments
        let mut w = watch();
        let changes = feed(&mut w, &every_100ms(1, 1_000, &[RAISED; 4]));
        let text = format!("{changes:?}").to_lowercase();
        for word in ["jam", "interfer", "attack", "hostile", "threat", "source:"] {
            assert!(!text.contains(word) || word == "source:" && text.contains("source: sntp"), "{word}");
        }
    }

    #[test]
    fn reception_is_degraded_when_the_floor_is_outside_for_longer_than_the_set_time() {
        // three readings outside cover exactly 300 ms: not longer. The fourth makes it so.
        let mut w = watch();
        let quiet = feed(&mut w, &every_100ms(1, 0, &[NORMAL; 10]));
        assert!(quiet.is_empty());
        let three = feed(&mut w, &every_100ms(1, 1_000, &[RAISED; 3]));
        assert!(three.is_empty() && w.status().next().unwrap().degraded_since.is_none());
        let fourth = feed(&mut w, &[reading(1, 1_300, RAISED + 50)]);
        let [Change::Degraded(d)] = fourth[..] else { panic!("{fourth:?}") };
        assert_eq!((d.range, d.boot, d.side, d.floor_cdb, d.uncertainty_cdb), (BAND, 1, Side::Above, RAISED + 50, 100));
        assert_eq!((d.since, d.at), (at(1_000 * MS), at(1_300 * MS)), "from the start of the stretch, said at the reading that made it long enough");
        assert_eq!(w.status().next().unwrap(), Status { range: BAND, degraded_since: Some((1, at(1_000 * MS))), last_reading: Some((1, 1_400 * MS)) });
        // while it stands it is not said again
        assert!(feed(&mut w, &every_100ms(1, 1_400, &[RAISED; 30])).is_empty());
        assert_eq!((w.stats().degraded, w.stats().restored, w.stats().readings), (1, 0, 44));

        // a floor that drops is outside too
        let mut w = watch();
        let changes = feed(&mut w, &every_100ms(1, 0, &[DEAD; 4]));
        assert!(matches!(changes[..], [Change::Degraded(Degraded { side: Side::Below, .. })]));
        // and the side said is the one of the reading that made the stretch long enough
        let mut w = watch();
        let changes = feed(&mut w, &every_100ms(1, 0, &[RAISED, RAISED, DEAD, DEAD]));
        assert!(matches!(changes[..], [Change::Degraded(Degraded { side: Side::Below, floor_cdb: DEAD, .. })]));
    }

    #[test]
    fn a_stretch_ends_with_a_reading_that_is_not_outside_or_with_a_gap() {
        let stretches = |floors: &[i16]| said(&feed(&mut watch(), &every_100ms(1, 0, floors)));
        assert_eq!(stretches(&[RAISED, RAISED, RAISED, RAISED]), [(true, 0, 300)]);
        // one reading inside the range, and the count starts again after it
        assert_eq!(stretches(&[RAISED, RAISED, RAISED, NORMAL, RAISED, RAISED, RAISED]), []);
        assert_eq!(stretches(&[RAISED, RAISED, RAISED, NORMAL, RAISED, RAISED, RAISED, RAISED]), [(true, 400, 700)]);
        // a reading at the edge of the range, which could be either, ends it as well
        assert_eq!(stretches(&[RAISED, RAISED, RAISED, -9_450, RAISED, RAISED, RAISED]), []);

        // readings 150 ms apart are one stretch; 151 ms apart are two
        let spaced = |gap_us: u64| {
            let mut w = watch();
            let readings: Vec<Floor> = (0..4u64).map(|i| Floor { stamp: at(i * (100 * MS + gap_us)), ..reading(1, 0, RAISED) }).collect();
            said(&feed(&mut w, &readings))
        };
        // (the second reading ends 350 ms after the first began)
        assert_eq!(spaced(150 * MS), [(true, 0, 250)]);
        assert_eq!(spaced(150 * MS + 1), []);
        // so one reading that did not arrive is passed over, and two are not
        let mut w = watch();
        let with_one_missing = [reading(1, 0, RAISED), reading(1, 200, RAISED), reading(1, 300, RAISED)];
        assert_eq!(said(&feed(&mut w, &with_one_missing)), [(true, 0, 300)]);
        let mut w = watch();
        let with_two_missing = [reading(1, 0, RAISED), reading(1, 300, RAISED), reading(1, 400, RAISED), reading(1, 500, RAISED)];
        assert_eq!(said(&feed(&mut w, &with_two_missing)), []);
    }

    #[test]
    fn a_reading_is_outside_only_by_more_than_its_own_uncertainty() {
        // the range ends at -95 dBFS and the reading is sure to within 1 dB
        let verdicts = |floor: i16, uncertainty_cdb: u16| {
            let mut w = Watch::<1>::new(Config { hold_us: 0, clear_us: 0, ..TIMES }, &[BAND]).unwrap();
            let outside = !feed(&mut w, &[Floor { uncertainty_cdb, ..reading(1, 0, floor) }]).is_empty();
            // inside is what a degraded band needs to be restored
            let mut w = Watch::<1>::new(Config { hold_us: 0, clear_us: 0, ..TIMES }, &[BAND]).unwrap();
            let changes = feed(&mut w, &[reading(1, 0, RAISED), Floor { uncertainty_cdb, ..reading(1, 100, floor) }]);
            (outside, changes.len() == 2, w.stats().unsure)
        };
        assert_eq!(verdicts(-9_400, 100), (false, false, 1), "1 dB above the end, sure to 1 dB: could be either");
        assert_eq!(verdicts(-9_399, 100), (true, false, 0));
        assert_eq!(verdicts(-9_600, 100), (false, true, 0), "inside with the uncertainty to spare");
        assert_eq!(verdicts(-9_599, 100), (false, false, 1));
        assert_eq!(verdicts(-11_101, 100), (true, false, 0));
        assert_eq!(verdicts(-11_100, 100), (false, false, 1));
        assert_eq!(verdicts(-10_900, 100), (false, true, 0));
        // an exact reading at either end is inside
        assert_eq!((verdicts(-9_500, 0), verdicts(-11_000, 0)), ((false, true, 0), (false, true, 0)));
        // a reading less sure than the range is wide can be shown outside and never inside
        assert_eq!((verdicts(-10_250, 800), verdicts(-8_000, 800)), ((false, false, 1), (true, false, 0)));
        // the widest figures a record can state do not wrap
        assert_eq!((verdicts(i16::MAX, u16::MAX), verdicts(i16::MIN, u16::MAX)), ((false, false, 1), (false, false, 1)));
    }

    #[test]
    fn reception_is_restored_when_the_floor_is_inside_for_longer_than_its_own_time() {
        let mut w = watch();
        assert_eq!(said(&feed(&mut w, &every_100ms(1, 0, &[RAISED; 20]))), [(true, 0, 300)]);
        // five readings inside cover exactly 500 ms: not longer. The sixth makes it so.
        assert!(feed(&mut w, &every_100ms(1, 2_000, &[NORMAL; 5])).is_empty());
        let sixth = feed(&mut w, &[reading(1, 2_500, NORMAL - 30)]);
        let [Change::Restored(r)] = sixth[..] else { panic!("{sixth:?}") };
        assert_eq!((r.range, r.boot, r.floor_cdb), (BAND, 1, NORMAL - 30));
        assert_eq!((r.since, r.at, r.lasted_us), (at(2_000 * MS), at(2_500 * MS), Some(2_000 * MS)), "outside from 0 s, inside again from 2 s");
        assert!(w.status().next().unwrap().degraded_since.is_none());
        assert_eq!((w.stats().degraded, w.stats().restored), (1, 1));

        // one reading outside, or one that could be either, and the count starts again
        for spoiler in [RAISED, -9_450] {
            let mut w = watch();
            feed(&mut w, &every_100ms(1, 0, &[RAISED; 4]));
            let floors = [NORMAL, NORMAL, NORMAL, NORMAL, spoiler, NORMAL, NORMAL, NORMAL, NORMAL, NORMAL, NORMAL];
            assert_eq!(said(&feed(&mut w, &every_100ms(1, 400, &floors[..10]))), [], "{spoiler}");
            assert_eq!(said(&feed(&mut w, &[reading(1, 1_400, NORMAL)])), [(false, 900, 1_400)], "{spoiler}");
        }
        // and it can be degraded again afterwards, counted from a new stretch
        let mut w = watch();
        let floors: Vec<i16> = [[RAISED; 4].as_slice(), &[NORMAL; 6], &[RAISED; 4]].concat();
        assert_eq!(said(&feed(&mut w, &every_100ms(1, 0, &floors))), [(true, 0, 300), (false, 400, 900), (true, 1_000, 1_300)]);
    }

    #[test]
    fn what_was_shown_stands_through_a_silence_and_through_a_restart() {
        // degraded, then nothing for a minute, then inside again: the stretch inside
        // starts where the readings do
        let mut w = watch();
        feed(&mut w, &every_100ms(1, 0, &[RAISED; 4]));
        assert_eq!(said(&feed(&mut w, &every_100ms(1, 60_000, &[NORMAL; 6]))), [(false, 60_000, 60_500)]);

        // An outside stretch does not reach over a restart: the unit's clock started again.
        let mut w = watch();
        feed(&mut w, &every_100ms(1, 5_000, &[RAISED; 3]));
        assert_eq!(said(&feed(&mut w, &every_100ms(2, 0, &[RAISED; 3]))), []);
        assert_eq!(said(&feed(&mut w, &[reading(2, 300, RAISED)])), [(true, 0, 300)]);
        // What was shown before the restart stands after it, and is not said again.
        assert!(feed(&mut w, &every_100ms(3, 0, &[RAISED; 10])).is_empty());
        assert_eq!(w.status().next().unwrap().degraded_since, Some((2, at(0))));
        // Restored in a later boot, the length is not known: two clocks.
        let restored = feed(&mut w, &every_100ms(3, 1_000, &[NORMAL; 6]));
        let [Change::Restored(r)] = restored[..] else { panic!("{restored:?}") };
        assert_eq!((r.boot, r.lasted_us, r.since), (3, None, at(1_000 * MS)));
        // a reading of a boot before the last one seen is not used
        let before = w.stats().out_of_order;
        assert!(feed(&mut w, &every_100ms(2, 9_000, &[RAISED; 10])).is_empty());
        assert_eq!(w.stats().out_of_order, before + 10);
    }

    #[test]
    fn readings_that_say_nothing_are_counted_and_change_nothing() {
        let mut w = watch();
        // another band, another gain state, another unit of power: no range for them
        let others = [
            Floor { centre_khz: 915_000, ..reading(1, 0, RAISED) },
            Floor { width_khz: 601, ..reading(1, 0, RAISED) },
            Floor { gain: 2, ..reading(1, 0, RAISED) },
            Floor { unit: Unit::CentiDbm, ..reading(1, 0, RAISED) },
        ];
        for _ in 0..5 {
            assert!(feed(&mut w, &others).is_empty());
        }
        assert_eq!((w.stats().no_range, w.status().next().unwrap().last_reading), (20, None));

        // a reading from less than half its window is not used; one from exactly half is
        let thin: Vec<Floor> = every_100ms(1, 0, &[RAISED; 8]).into_iter().map(|f| Floor { covered_pm: 499, ..f }).collect();
        assert!(feed(&mut w, &thin).is_empty());
        assert_eq!((w.stats().thin, w.status().next().unwrap().last_reading), (8, None));
        let half: Vec<Floor> = every_100ms(1, 1_000, &[RAISED; 4]).into_iter().map(|f| Floor { covered_pm: 500, ..f }).collect();
        assert_eq!(said(&feed(&mut w, &half)), [(true, 1_000, 1_300)]);

        // a reading that begins before the one before it ended is not used
        let mut w = watch();
        let overlapping = [reading(1, 0, RAISED), reading(1, 50, RAISED), reading(1, 99, RAISED), reading(1, 0, NORMAL)];
        assert!(feed(&mut w, &overlapping).is_empty());
        assert_eq!((w.stats().out_of_order, w.status().next().unwrap().last_reading), (3, Some((1, 100 * MS))));
        // and so cannot stretch three real readings into four
        assert_eq!(said(&feed(&mut w, &[reading(1, 100, RAISED), reading(1, 150, RAISED), reading(1, 200, RAISED)])), []);
        assert_eq!(said(&feed(&mut w, &[reading(1, 300, RAISED)])), [(true, 0, 300)]);

        // a stretch that would end past the end of the clock's range does not wrap
        let mut w = watch();
        let last = Floor { stamp: at(u64::MAX - 10), ..reading(1, 0, RAISED) };
        assert!(feed(&mut w, &[last]).is_empty());
        assert_eq!(w.status().next().unwrap().last_reading, Some((1, u64::MAX)));
    }

    #[test]
    fn each_band_and_gain_state_is_followed_alone() {
        let high_gain = Range { gain: 2, low_cdb: -9_000, high_cdb: -7_500, ..BAND };
        let ism = Range { centre_khz: 2_441_750, width_khz: 83_500, ..BAND };
        let mut w = Watch::<4>::new(TIMES, &[BAND, high_gain, ism]).unwrap();
        let mut out = Vec::new();
        for i in 0..6u64 {
            let t = i * 100;
            // -80 dBFS is outside the first range and inside the second, which is for another gain state
            w.on_floor(&reading(1, t, RAISED), |c| out.push(c));
            w.on_floor(&Floor { gain: 2, ..reading(1, t, RAISED) }, |c| out.push(c));
            w.on_floor(&Floor { centre_khz: ism.centre_khz, width_khz: ism.width_khz, ..reading(1, t, NORMAL) }, |c| out.push(c));
        }
        let [Change::Degraded(d)] = out[..] else { panic!("{out:?}") };
        assert_eq!(d.range, BAND);
        let states: Vec<bool> = w.status().map(|s| s.degraded_since.is_some()).collect();
        assert_eq!(states, [true, false, false]);
        assert_eq!(w.status().map(|s| s.range).collect::<Vec<_>>(), [BAND, high_gain, ism]);
    }
}
