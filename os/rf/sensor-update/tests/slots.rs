// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The start decision, by scene and then under a long run of random offers, restarts,
//! damage and confirmations. The verifier is a stand-in that says what the test tells
//! it to: no signature is checked anywhere here.

use sensor_ingest::{UpdateState, UpdateStatus};
use sensor_update::{abandon, at_start, confirm, offer, receive, stage, Decision, Found, OfferRefusal, Start, Stored, Trial};

const GOOD: fn(u32) -> Found = |version_counter| Found::Verified { version_counter };
const STARTS: u8 = 3;

fn said(state: UpdateState, slot: u8, version_counter: u32) -> Option<UpdateStatus> {
    Some(UpdateStatus { state, slot, version_counter })
}

fn slot(slot: u8, version_counter: u32, on_trial: bool) -> Start {
    Start::Slot { slot, version_counter, on_trial }
}

#[test]
fn a_unit_as_it_leaves_the_factory_starts_its_one_image() {
    let stored = Stored::first(3);
    assert_eq!(at_start(stored, [GOOD(3), Found::Refused]), Decision { start: slot(0, 3, false), stored, report: None });
}

#[test]
fn a_new_image_runs_on_trial_and_is_kept_once_it_has_shaken_hands_and_passed_its_self_test() {
    let stored = Stored::first(3);
    assert_eq!(offer(&stored, 4), Ok(1), "never the kept slot");
    let (stored, report) = stage(stored, 4, STARTS).unwrap();
    assert_eq!(report, UpdateStatus { state: UpdateState::Verifying, slot: 1, version_counter: 4 });

    let d = at_start(stored, [GOOD(3), GOOD(4)]);
    assert_eq!(d.start, slot(1, 4, true));
    assert_eq!(d.report, said(UpdateState::Trial, 1, 4));
    assert_eq!(d.stored, Stored { active: 0, floor: 3, trial: Some(Trial { slot: 1, starts_left: 2, offered: 4 }), unproven: true }, "the floor waits");

    // One of the two is not enough.
    assert_eq!(confirm(d.stored, d.start, true, false), (d.stored, None));
    assert_eq!(confirm(d.stored, d.start, false, true), (d.stored, None));
    let (kept, report) = confirm(d.stored, d.start, true, true);
    assert_eq!(report, said(UpdateState::Kept, 1, 4));
    assert_eq!(kept, Stored { active: 1, floor: 4, trial: None, unproven: false });

    assert_eq!(at_start(kept, [GOOD(3), GOOD(4)]).start, slot(1, 4, false));
    // The next image goes to the slot the old one is in.
    assert_eq!(offer(&kept, 5), Ok(0));
}

#[test]
fn an_image_that_is_never_confirmed_gets_its_starts_and_then_the_unit_goes_back() {
    let (mut stored, _) = stage(Stored::first(3), 4, STARTS).unwrap();
    let slots = [GOOD(3), GOOD(4)];
    for left in (0..STARTS).rev() {
        let d = at_start(stored, slots);
        assert_eq!(d.start, slot(1, 4, true));
        assert_eq!(d.stored.trial.unwrap().starts_left, left);
        stored = d.stored;
    }
    let d = at_start(stored, slots);
    assert_eq!(d.start, slot(0, 3, false), "back on the image that was kept");
    assert_eq!(d.report, said(UpdateState::ReturnedToPrevious, 1, 4));
    assert_eq!(d.stored, Stored { unproven: true, ..Stored::first(3) }, "the floor never moved, so going back was possible");
    // And it stays there.
    assert_eq!(at_start(d.stored, slots), Decision { start: slot(0, 3, false), stored: d.stored, report: None });
    // A confirmation that comes after the trial is over keeps nothing.
    assert_eq!(confirm(d.stored, slot(1, 4, true), true, true), (d.stored, None));
}

#[test]
fn a_failed_self_test_ends_the_trial_at_once() {
    let (stored, _) = stage(Stored::first(3), 4, STARTS).unwrap();
    let d = at_start(stored, [GOOD(3), GOOD(4)]);
    let (after, report) = abandon(d.stored, d.start);
    assert_eq!(report, said(UpdateState::ReturnedToPrevious, 1, 4));
    assert_eq!(after, Stored { unproven: true, ..Stored::first(3) });
    assert_eq!(at_start(after, [GOOD(3), GOOD(4)]).start, slot(0, 3, false));
    // An image that is not on trial has no trial to give up.
    assert_eq!(abandon(after, slot(0, 3, false)), (after, None));
}

#[test]
fn a_tampered_image_is_never_started() {
    // Written to the slot, and the verifier refuses it.
    let (stored, _) = stage(Stored::first(3), 4, STARTS).unwrap();
    let d = at_start(stored, [GOOD(3), Found::Refused]);
    assert_eq!(d.start, slot(0, 3, false));
    assert_eq!(d.report, said(UpdateState::RefusedSignature, 1, 4));
    assert_eq!(d.stored, Stored { unproven: true, ..Stored::first(3) });

    // Damaged between two starts of its trial.
    let (stored, _) = stage(Stored::first(3), 4, STARTS).unwrap();
    let d = at_start(stored, [GOOD(3), GOOD(4)]);
    let d = at_start(d.stored, [GOOD(3), Found::Refused]);
    assert_eq!((d.start, d.report), (slot(0, 3, false), said(UpdateState::RefusedSignature, 1, 4)));
}

#[test]
fn an_older_image_is_refused_when_offered_and_again_when_found() {
    let kept = Stored { active: 1, floor: 4, trial: None, unproven: false };
    assert_eq!(offer(&kept, 3), Err(OfferRefusal::BelowFloor { offered: 3, floor: 4 }));
    assert_eq!(stage(kept, 3, STARTS), None);
    assert_eq!(offer(&kept, 4), Ok(0), "the same version again is not a step back");

    // Offered as 5, and the signed image in the slot turns out to be 2.
    let (stored, _) = stage(kept, 5, STARTS).unwrap();
    let d = at_start(stored, [GOOD(2), GOOD(4)]);
    assert_eq!(d.start, slot(1, 4, false));
    assert_eq!(d.report, said(UpdateState::RefusedVersion, 0, 2));
    assert_eq!(d.stored, Stored { unproven: true, ..kept }, "the trial is over and what the slot holds stays unproven");
}

#[test]
fn when_the_kept_image_is_damaged_the_older_one_does_not_come_back() {
    // Slot 1 was kept at version 4; slot 0 still holds version 3, properly signed.
    let kept = Stored { active: 1, floor: 4, trial: None, unproven: false };
    let d = at_start(kept, [GOOD(3), Found::Refused]);
    assert_eq!(d.start, Start::Recovery, "a signed older image is still a rollback");
    assert_eq!(d.stored, kept);

    // From recovery, an image that is not a step back is taken into the other slot.
    assert_eq!(offer(&kept, 3), Err(OfferRefusal::BelowFloor { offered: 3, floor: 4 }));
    let (stored, _) = stage(kept, 4, STARTS).unwrap();
    let d = at_start(stored, [GOOD(4), Found::Refused]);
    assert_eq!(d.start, slot(0, 4, true));
    let (kept, _) = confirm(d.stored, d.start, true, true);
    assert_eq!(kept, Stored { active: 0, floor: 4, trial: None, unproven: false });
}

#[test]
fn when_the_kept_image_is_damaged_an_equal_one_in_the_other_slot_runs() {
    let kept = Stored { active: 1, floor: 4, trial: None, unproven: false };
    let d = at_start(kept, [GOOD(4), Found::Refused]);
    assert_eq!(d.start, slot(0, 4, false));
    assert_eq!(d.stored, Stored { active: 0, floor: 4, trial: None, unproven: false });
}

#[test]
fn an_unconfirmed_image_does_not_become_the_kept_one_by_default() {
    // The trial has no starts left and the kept image is damaged.
    let stored = Stored { active: 0, floor: 3, trial: Some(Trial { slot: 1, starts_left: 0, offered: 4 }), unproven: true };
    let d = at_start(stored, [Found::Refused, GOOD(4)]);
    assert_eq!(d.start, Start::Recovery);
    assert_eq!(d.report, said(UpdateState::ReturnedToPrevious, 1, 4));
    // nor at the start after that, when no trial is left to remember it by
    assert_eq!(d.stored, Stored { active: 0, floor: 3, trial: None, unproven: true });
    assert_eq!(at_start(d.stored, [Found::Refused, GOOD(4)]), Decision { start: Start::Recovery, stored: d.stored, report: None });
}

#[test]
fn an_image_that_gave_its_trial_up_is_not_started_when_the_kept_one_goes() {
    let (marked, _) = receive(Stored::first(3), 4).unwrap();
    let (stored, _) = stage(marked, 4, STARTS).unwrap();
    let d = at_start(stored, [GOOD(3), GOOD(4)]);
    let (stored, report) = abandon(d.stored, d.start);
    assert_eq!(report, said(UpdateState::ReturnedToPrevious, 1, 4));
    assert_eq!(stored, Stored { active: 0, floor: 3, trial: None, unproven: true });
    // the kept image still runs; when it is damaged the one that gave up does not take its place
    assert_eq!(at_start(stored, [GOOD(3), GOOD(4)]).start, slot(0, 3, false));
    assert_eq!(at_start(stored, [Found::Refused, GOOD(4)]), Decision { start: Start::Recovery, stored, report: None });
    // a new offer is taken over it, and that one can be kept
    assert_eq!(receive(stored, 5), Ok((stored, 1)));
    let (stored, _) = stage(stored, 5, STARTS).unwrap();
    let d = at_start(stored, [Found::Refused, GOOD(5)]);
    assert_eq!(d.start, slot(1, 5, true));
    assert_eq!(confirm(d.stored, d.start, true, true).0, Stored { active: 1, floor: 5, trial: None, unproven: false });
}

#[test]
fn an_image_written_and_never_staged_is_not_started() {
    // the mark is stored before the first byte of the image; power goes before the trial is staged
    let (marked, target) = receive(Stored::first(3), 4).unwrap();
    assert_eq!((marked, target), (Stored { active: 0, floor: 3, trial: None, unproven: true }, 1));
    assert_eq!(at_start(marked, [GOOD(3), GOOD(4)]).start, slot(0, 3, false));
    assert_eq!(at_start(marked, [Found::Refused, GOOD(4)]), Decision { start: Start::Recovery, stored: marked, report: None });
    // an offer that would be refused marks nothing
    assert_eq!(receive(Stored::first(3), 2), Err(OfferRefusal::BelowFloor { offered: 2, floor: 3 }));
    assert_eq!(receive(stage(marked, 4, STARTS).unwrap().0, 5), Err(OfferRefusal::OnTrial));
}

#[test]
fn keeping_an_image_leaves_the_one_before_it_as_the_proven_other() {
    // version 4 again over version 4: once it is kept, the first is what the other slot holds
    let (stored, _) = stage(Stored::first(4), 4, STARTS).unwrap();
    assert!(stored.unproven, "staging marks the slot even where receive was left out");
    let d = at_start(stored, [GOOD(4), GOOD(4)]);
    let (kept, _) = confirm(d.stored, d.start, true, true);
    assert_eq!(kept, Stored { active: 1, floor: 4, trial: None, unproven: false });
    assert_eq!(at_start(kept, [GOOD(4), Found::Refused]).start, slot(0, 4, false));
}

#[test]
fn a_report_from_the_slot_that_is_not_on_trial_changes_nothing() {
    let (stored, _) = stage(Stored::first(3), 4, STARTS).unwrap();
    assert_eq!(stored.trial.map(|t| t.slot), Some(1));
    // an image that says it is on trial in the kept slot: nothing is kept, nothing given up
    assert_eq!(confirm(stored, slot(0, 3, true), true, true), (stored, None));
    assert_eq!(abandon(stored, slot(0, 3, true)), (stored, None));
    // and the one that is on trial is still heard
    assert_eq!(confirm(stored, slot(1, 4, true), true, true).1, said(UpdateState::Kept, 1, 4));
}

#[test]
fn one_trial_at_a_time() {
    let (stored, _) = stage(Stored::first(3), 4, STARTS).unwrap();
    assert_eq!(offer(&stored, 5), Err(OfferRefusal::OnTrial));
    assert_eq!(stage(stored, 5, STARTS), None);
    assert_eq!(stage(Stored::first(3), 4, 0), None, "a trial with no start is no trial");
}

#[test]
fn storage_that_cannot_be_read_starts_the_recovery_image() {
    for stored in [
        Stored { active: 2, floor: 0, trial: None, unproven: false },
        Stored { active: 0, floor: 0, trial: Some(Trial { slot: 0, starts_left: 3, offered: 9 }), unproven: true },
        Stored { active: 1, floor: 0, trial: Some(Trial { slot: 7, starts_left: 3, offered: 9 }), unproven: true },
        // a trial of an image that counts as proven
        Stored { active: 1, floor: 0, trial: Some(Trial { slot: 0, starts_left: 3, offered: 9 }), unproven: false },
    ] {
        assert!(!stored.readable());
        assert_eq!(at_start(stored, [GOOD(9), GOOD(9)]), Decision { start: Start::Recovery, stored, report: None });
        assert_eq!(offer(&stored, 9), Err(OfferRefusal::Unreadable));
        assert_eq!(stage(stored, 9, STARTS), None);
        assert_eq!(confirm(stored, slot(1, 9, true), true, true), (stored, None));
        assert_eq!(abandon(stored, slot(1, 9, true)), (stored, None));
    }
}

/// The usual constants of a 64-bit linear congruential generator, as `rf-fuzz` uses.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % below
    }
}

#[test]
fn whatever_is_offered_damaged_or_left_unconfirmed_the_rules_hold() {
    let mut rng = Lcg(0x5107_5107);
    let mut slots = [GOOD(1), Found::Refused];
    let mut stored = Stored::first(1);
    // What the test knows and the code is not told.
    let mut highest_kept = 1u32;
    let mut trial_starts = 0u8;
    // which slots hold an image that left the factory there or was kept
    let mut proven = [true, false];
    let (mut starts, mut recoveries, mut kept, mut returned, mut refused_offers) = (0u64, 0u64, 0u64, 0u64, 0u64);

    for _ in 0..400_000 {
        // Between two starts: an offer, some damage, or nothing.
        match rng.next(6) {
            0 | 1 => {
                let version_counter = highest_kept.saturating_sub(2) + rng.next(6) as u32;
                match offer(&stored, version_counter) {
                    Ok(target) => {
                        assert_ne!(target, stored.active, "the kept slot was named for writing");
                        assert!(version_counter >= highest_kept);
                        // the slot is marked before anything is written to it
                        stored = receive(stored, version_counter).expect("what is offered can be received").0;
                        proven[target as usize] = false;
                        // What lands in the slot: the image, a damaged one, or a signed older one.
                        slots[target as usize] = match rng.next(8) {
                            0 => Found::Refused,
                            1 => GOOD(version_counter.saturating_sub(1 + rng.next(3) as u32)),
                            _ => GOOD(version_counter),
                        };
                        stored = stage(stored, version_counter, STARTS).expect("what was offered can be staged").0;
                        trial_starts = 0;
                    }
                    Err(OfferRefusal::BelowFloor { .. }) => {
                        assert!(version_counter < highest_kept);
                        refused_offers += 1;
                    }
                    Err(OfferRefusal::OnTrial) => assert!(stored.trial.is_some()),
                    Err(OfferRefusal::Unreadable) => panic!("the storage was written by the code under test"),
                }
            }
            2 if rng.next(4) == 0 => slots[rng.next(2) as usize] = Found::Refused, // a slot rots
            _ => {}
        }

        let before = stored;
        let d = at_start(stored, slots);
        assert!(d.stored.readable());
        assert_eq!(d.stored.floor, before.floor, "a start moved the floor");
        starts += 1;
        match d.start {
            Start::Slot { slot, version_counter, on_trial } => {
                assert_eq!(slots[slot as usize], GOOD(version_counter), "started what the verifier did not accept");
                assert!(version_counter >= highest_kept, "started {version_counter} after {highest_kept} was kept");
                if on_trial {
                    trial_starts += 1;
                    assert!(trial_starts <= STARTS, "a trial ran {trial_starts} times unconfirmed");
                    assert_ne!(slot, d.stored.active);
                } else {
                    assert_eq!(slot, d.stored.active);
                    assert!(d.stored.trial.is_none());
                    assert!(proven[slot as usize], "an image that was never kept was started off trial");
                }
            }
            Start::Recovery => {
                recoveries += 1;
                // Only when the kept slot cannot run: a bad update alone never costs the unit its image.
                let kept_runs = matches!(slots[before.active as usize], Found::Verified { version_counter } if version_counter >= before.floor);
                assert!(!kept_runs, "recovery with a kept image that runs");
            }
        }
        if d.report.is_some_and(|r| r.state == UpdateState::ReturnedToPrevious) {
            returned += 1;
        }
        stored = d.stored;

        // While it runs: a trial image may shake hands and pass, fail, or do neither.
        let (after, report) = match rng.next(5) {
            0 | 1 => confirm(stored, d.start, true, true),
            2 => confirm(stored, d.start, rng.next(2) == 0, false),
            3 => abandon(stored, d.start),
            _ => (stored, None),
        };
        assert!(after.floor >= stored.floor, "the floor went down");
        if let Some(UpdateStatus { state: UpdateState::Kept, slot, version_counter }) = report {
            assert_eq!(d.start, Start::Slot { slot, version_counter, on_trial: true }, "kept something that was not running on trial");
            assert_eq!((after.active, after.floor, after.trial), (slot, version_counter.max(stored.floor), None));
            highest_kept = highest_kept.max(version_counter);
            proven[slot as usize] = true;
            kept += 1;
        } else {
            assert_eq!((after.active, after.floor), (stored.active, stored.floor));
        }
        stored = after;
        assert_eq!(stored.floor, highest_kept, "the floor is the highest version that was kept");
    }
    println!("{starts} starts: {kept} images kept, {returned} trials run out, {refused_offers} older offers refused, {recoveries} starts of the recovery image, floor {highest_kept}");
    // The figures the README states.
    assert_eq!((starts, kept, returned, refused_offers, recoveries), (400_000, 40_278, 3_924, 40_009, 50_373));
}
