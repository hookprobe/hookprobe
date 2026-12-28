// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A unit that keeps its state in the two copies of `store` and loses power while it
//! writes. The store is two arrays here and the verifier a stand-in: no flash, no
//! signature.

use sensor_ingest::{UpdateState, UpdateStatus};
use sensor_update::store::{load, next, Loaded, Read, COPY_LEN};
use sensor_update::{abandon, at_start, confirm, offer, receive, stage, Found, Start, Stored};

const GOOD: fn(u32) -> Found = |version_counter| Found::Verified { version_counter };
const STARTS: u8 = 3;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % below
    }
}

/// The store and what happened to the writes aimed at it.
struct Unit {
    copies: [[u8; COPY_LEN]; 2],
    rng: Lcg,
    /// One write in this many is cut. 0: none is.
    cut_one_in: u64,
    writes: u32,
    cuts: u32,
    cuts_that_left_the_new_state: u32,
}

impl Unit {
    fn new(seed: u64, cut_one_in: u64) -> Unit {
        Unit { copies: [[0xFF; COPY_LEN]; 2], rng: Lcg(seed), cut_one_in, writes: 0, cuts: 0, cuts_that_left_the_new_state: 0 }
    }

    fn read(&self) -> Read {
        load([&self.copies[0], &self.copies[1]])
    }

    fn held(&self) -> Loaded {
        match self.read() {
            Read::Loaded(held) => held,
            other => panic!("the store holds no state: {other:?}"),
        }
    }

    /// Write `stored` as the store's next state. `false` when power went during the
    /// write: the copy then holds some of the new bytes, and under them the old ones,
    /// erased ones or made-up ones. Either way the store holds the state before or the
    /// new one, and which is checked here.
    fn save(&mut self, stored: Stored) -> bool {
        let before = self.read();
        let write = next(&before, &stored).expect("a state this crate made, after its own store");
        let copy = &mut self.copies[write.copy as usize];
        self.writes += 1;
        if self.cut_one_in == 0 || self.rng.next(self.cut_one_in) != 0 {
            *copy = write.bytes;
            assert_eq!(self.held().stored, stored);
            return true;
        }
        self.cuts += 1;
        let cut = self.rng.next(COPY_LEN as u64) as usize;
        match self.rng.next(4) {
            0 => {}
            1 => *copy = [0xFF; COPY_LEN],
            2 => *copy = [0; COPY_LEN],
            _ => copy.iter_mut().for_each(|b| *b = self.rng.next(256) as u8),
        }
        copy[..cut].copy_from_slice(&write.bytes[..cut]);
        match (before, self.read()) {
            (Read::Nothing, Read::Nothing) => {}
            (Read::Loaded(was), Read::Loaded(is)) if is.stored == was.stored && is.seq == was.seq => {}
            (_, Read::Loaded(is)) if is.stored == stored && self.copies[write.copy as usize] == write.bytes => self.cuts_that_left_the_new_state += 1,
            (was, is) => panic!("a cut write left {is:?} after {was:?}, writing {stored:?}"),
        }
        false
    }
}

#[test]
fn a_unit_that_loses_power_while_it_writes_keeps_to_the_rules() {
    let mut unit = Unit::new(1, 0);
    // at the factory, with power that stays: the state written twice
    assert!(unit.save(Stored::first(3)) && unit.save(Stored::first(3)));
    assert_eq!(unit.held(), Loaded { stored: Stored::first(3), seq: 2, copy: 1, settled: true });
    unit.cut_one_in = 5;

    let mut slots = [GOOD(3), Found::Refused];
    let (mut highest_floor, mut trial_starts) = (3u32, 0u8);
    let (mut starts, mut kept, mut recoveries, mut lost_before_start, mut settled_at_power_on) = (0u32, 0u32, 0u32, 0u32, 0u32);
    for _ in 0..200_000 {
        // power comes on
        let held = unit.held();
        settled_at_power_on += held.settled as u32;
        let stored = held.stored;
        assert!(stored.floor >= highest_floor, "the floor read is {} after {highest_floor}", stored.floor);
        highest_floor = stored.floor;
        if unit.rng.next(16) == 0 {
            slots[unit.rng.next(2) as usize] = Found::Refused; // a slot rots
        }

        // the first stage decides, and stores its decision before it starts anything
        let d = at_start(stored, slots);
        if !unit.save(d.stored) {
            lost_before_start += 1;
            continue;
        }
        starts += 1;
        match d.start {
            Start::Slot { slot, version_counter, on_trial } => {
                assert_eq!(slots[slot as usize], GOOD(version_counter), "started what the verifier did not accept");
                assert!(version_counter >= highest_floor, "started {version_counter} under the floor {highest_floor}");
                if on_trial {
                    trial_starts += 1;
                    assert!(trial_starts <= STARTS, "a trial ran {trial_starts} times unconfirmed");
                }
            }
            Start::Recovery => recoveries += 1,
        }
        let mut stored = d.stored;

        // while it runs: an offer, a confirmation, a failed self-test, or nothing; any
        // write of these can be the one during which power goes
        match unit.rng.next(6) {
            0 | 1 => {
                let version_counter = highest_floor.saturating_sub(1) + unit.rng.next(4) as u32;
                if let Ok(target) = offer(&stored, version_counter) {
                    // the mark that the slot holds nothing proven is stored before the image is written
                    let marked = receive(stored, version_counter).expect("what is offered can be received").0;
                    if marked != stored && !unit.save(marked) {
                        continue;
                    }
                    stored = marked;
                    slots[target as usize] = if unit.rng.next(8) == 0 { Found::Refused } else { GOOD(version_counter) };
                    trial_starts = 0;
                    stored = stage(stored, version_counter, STARTS).expect("what was offered can be staged").0;
                    if !unit.save(stored) {
                        continue;
                    }
                }
            }
            2 | 3 => {
                let (after, report) = confirm(stored, d.start, true, true);
                if after != stored {
                    let done = unit.save(after);
                    // an image counts as kept from the moment the store holds it so
                    if unit.held().stored == after {
                        assert!(matches!(report, Some(UpdateStatus { state: UpdateState::Kept, .. })));
                        kept += 1;
                    }
                    if !done {
                        continue;
                    }
                    stored = after;
                }
            }
            4 => {
                let (after, _) = abandon(stored, d.start);
                if after != stored && !unit.save(after) {
                    continue;
                }
                stored = after;
            }
            _ => {}
        }
        // sometimes the state is written a second time, so that both copies hold it
        if unit.rng.next(3) == 0 && !unit.save(stored) {
            continue;
        }
    }
    println!(
        "{starts} starts, {} writes, {} cut ({} of them left the new state), {lost_before_start} power losses before a start, {kept} images kept, {recoveries} starts of the recovery image, floor {highest_floor}, both copies alike at {settled_at_power_on} power-ons",
        unit.writes, unit.cuts, unit.cuts_that_left_the_new_state
    );
    // the figures the README states
    assert_eq!((starts, unit.writes, unit.cuts, unit.cuts_that_left_the_new_state), (159_921, 308_739, 61_713, 18));
    assert_eq!((lost_before_start, kept, recoveries, highest_floor, settled_at_power_on), (40_079, 9_846, 40_752, 9_710, 97_315));
}

#[test]
fn losing_one_copy_takes_the_state_back_one_write_until_both_hold_it() {
    let mut unit = Unit::new(2, 0);
    assert!(unit.save(Stored::first(3)) && unit.save(Stored::first(3)));
    // an image with the counter 4 is offered, tried and kept
    let (staged, _) = stage(unit.held().stored, 4, STARTS).unwrap();
    assert!(unit.save(staged));
    let d = at_start(unit.held().stored, [GOOD(3), GOOD(4)]);
    assert!(unit.save(d.stored));
    let earlier = unit.copies;
    let (kept, _) = confirm(d.stored, d.start, true, true);
    assert_eq!((kept.active, kept.floor, kept.trial), (1, 4, None));
    assert!(unit.save(kept));
    let held = unit.held();
    assert_eq!((held.stored, held.settled), (kept, false));

    // the copy that holds the kept state is lost before the second write: the state
    // before comes back, the trial with two starts left and the floor at 3
    let whole = unit.copies;
    unit.copies[held.copy as usize] = [0xFF; COPY_LEN];
    let back = unit.held();
    assert_eq!((back.stored, back.seq, back.settled), (d.stored, held.seq - 1, false));
    assert_eq!((back.stored.floor, back.stored.trial.map(|t| t.starts_left)), (3, Some(2)));
    // the other copy lost instead: nothing changes
    unit.copies = whole;
    unit.copies[1 - held.copy as usize] = [0; COPY_LEN];
    assert_eq!(unit.held().stored, kept);

    // written a second time, the state survives the loss of either copy
    unit.copies = whole;
    assert!(unit.save(kept));
    let settled = unit.held();
    assert_eq!((settled.stored, settled.seq, settled.settled), (kept, held.seq + 1, true));
    for lost in 0..2 {
        let mut copies = unit.copies;
        copies[lost] = [0xFF; COPY_LEN];
        match load([&copies[0], &copies[1]]) {
            Read::Loaded(left) => assert_eq!((left.stored, left.copy as usize, left.settled), (kept, 1 - lost, false)),
            other => panic!("{other:?}"),
        }
    }
    // both lost: nothing, and a state that cannot be read starts the recovery image
    assert_eq!(load([&[0xFF; COPY_LEN], &[0; COPY_LEN]]), Read::Nothing);
    // both copies put back as they were before the image was kept: they are read, and
    // the floor is 3 again. The checksum is no seal
    assert_eq!(unit.held().stored.floor, 4);
    unit.copies = earlier;
    assert_eq!((unit.held().stored, unit.held().stored.floor), (d.stored, 3));
}
