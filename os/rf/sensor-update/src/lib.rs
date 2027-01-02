// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

//! # sensor-update
//!
//! Which image a sensor unit starts. Backlog item B-3 ("bitstream and firmware signing
//! with recovery image") asks that a tampered image is refused, the recovery image
//! boots and a rollback is refused. This is the part of that with no cryptography and
//! no hardware in it: the decision, given what the verifier found.
//!
//! It follows section 4 of `docs/hardware/RF_SENSOR_FIRMWARE_TRUST_BOUNDARY.md`:
//!
//! | Requirement | Here |
//! |---|---|
//! | 3. The unit verifies the image itself, before execution | [`at_start`] starts only a slot the caller's verifier accepted ([`Found::Verified`]) |
//! | 4. A version counter that cannot decrease prevents downgrade | [`Stored::floor`] only rises, and nothing below it starts |
//! | 5. Two slots. A new image runs on trial; it is kept only after it completes a handshake with its node and passes self-test, otherwise the unit returns to the previous slot | [`stage`], [`confirm`], [`abandon`], and the starts a trial has left |
//!
//! and section 7: "Update fails verification or trial: stay on or return to the
//! previous slot".
//!
//! ## The rules
//!
//! At every start ([`at_start`]):
//!
//! 1. A slot on trial is started if the verifier accepted it, its version counter is
//!    not below the floor, and it has a start left. Each such start uses one up.
//! 2. Otherwise the trial is over, and the kept slot is started if the verifier
//!    accepted it and it is not below the floor.
//! 3. Otherwise the other slot is, on the same two conditions, unless what it holds was
//!    offered and has never been kept ([`Stored::unproven`]).
//! 4. Otherwise the recovery image is.
//!
//! While running: an offer below the floor is refused, and so is any offer while a
//! trial runs ([`offer`]); a new image is only ever written to the slot that is not
//! kept, and before its first byte is written that slot is marked as holding nothing
//! proven ([`receive`]); the mark goes, and the floor rises to an image's version
//! counter, when that image is kept ([`confirm`]), not before. So a trial that fails
//! can still go back, an image that was kept cannot be replaced by an older one, and an
//! image is started off trial only if it left the factory in its slot or was kept.
//!
//! ## What this is not, and what it rests on
//!
//! - **Not a verifier.** Whether an image is signed, by whom and with which schemes is
//!   the caller's answer, [`Found`]. The signing identity for sensor firmware is not
//!   decided, and nothing here touches a key.
//! - **Not firmware and not a first stage.** No processor is chosen. Only a bench calls this.
//! - **[`Stored`] must survive a restart and be written whole or not at all.** [`store`]
//!   keeps it in two copies so that a write cut short is not read as a whole one, on
//!   the conditions it states. One that cannot be read starts the recovery image.
//! - **The floor must be kept where a running image cannot lower it.** Here it is a
//!   number the caller stores.
//! - **The version counter of an image is read only from an image the verifier
//!   accepted.** A refused image has none.
//!
//! `no_std`, no heap, no floating point.

use sensor_ingest::{UpdateState, UpdateStatus};

pub mod store;

/// What survives a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    /// The slot that was last kept: 0 or 1.
    pub active: u8,
    /// No image with a version counter below this starts. It only rises.
    pub floor: u32,
    pub trial: Option<Trial>,
    /// What the slot that is not kept holds was offered and has never been kept: an
    /// image on trial, one whose trial ended, or one that was being written. Set
    /// before the first byte of a new image is written ([`receive`]) and cleared only
    /// when an image is kept ([`confirm`]), after which the other slot holds the image
    /// that was kept before it. While it is set, that slot is started on trial or not
    /// at all.
    pub unproven: bool,
}

/// An image waiting to prove itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Trial {
    /// The slot it is in: the one that is not kept.
    pub slot: u8,
    /// How many more times it may be started without being confirmed.
    pub starts_left: u8,
    /// The version counter it was offered with. For the status record only: what
    /// decides is the counter of the verified image.
    pub offered: u32,
}

impl Stored {
    /// As a unit leaves the factory: slot 0 kept, with the version counter of its image.
    pub const fn first(version_counter: u32) -> Stored {
        Stored { active: 0, floor: version_counter, trial: None, unproven: false }
    }

    /// Whether this can be something [`at_start`], [`receive`], [`stage`] or
    /// [`confirm`] wrote: a kept slot that exists, a trial only in the other one, and
    /// no trial of an image that counts as proven.
    pub fn readable(&self) -> bool {
        self.active < 2 && self.trial.is_none_or(|t| t.slot < 2 && t.slot != self.active && self.unproven)
    }
}

/// What the verifier found in a slot at this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// Nothing it accepts: empty, damaged, a signature that fails, or firmware without
    /// its bitstream.
    Refused,
    /// One signed image holding firmware and bitstream, with this version counter.
    Verified { version_counter: u32 },
}

/// What to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    Slot { slot: u8, version_counter: u32, on_trial: bool },
    /// Neither slot can run. The recovery image keeps telemetry and takes an offer.
    Recovery,
}

/// What [`at_start`] decided. A status names the slot and the version counter of the
/// image it is about: the one on trial, refused, kept or given up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub start: Start,
    /// To be stored before the image is started.
    pub stored: Stored,
    /// What to tell the node, once there is a channel.
    pub report: Option<UpdateStatus>,
}

fn status(state: UpdateState, slot: u8, version_counter: u32) -> UpdateStatus {
    UpdateStatus { state, slot, version_counter }
}

/// The decision of the first stage, from what is stored and what the verifier found in
/// slot 0 and slot 1.
pub fn at_start(stored: Stored, slots: [Found; 2]) -> Decision {
    at_start_asking(stored, |slot| slots[slot as usize])
}

/// The same decision, for a verifier that is slow: `found` is asked about a slot (0 or 1)
/// only when the decision turns on it, and about each slot at most once. A kept image that
/// starts is the only one checked; so is an image on trial that starts. **Nothing is
/// learned about a slot that was not asked about**, and the decision does not say which
/// were.
pub fn at_start_asking(stored: Stored, mut found: impl FnMut(u8) -> Found) -> Decision {
    if !stored.readable() {
        return Decision { start: Start::Recovery, stored, report: None };
    }
    let above_floor = |found: Found| match found {
        Found::Verified { version_counter } if version_counter >= stored.floor => Some(version_counter),
        _ => None,
    };
    let mut next = stored;
    let mut report = None;
    if let Some(trial) = stored.trial {
        let image = found(trial.slot);
        match (image, above_floor(image)) {
            (_, Some(version_counter)) if trial.starts_left > 0 => {
                next.trial = Some(Trial { starts_left: trial.starts_left - 1, ..trial });
                return Decision {
                    start: Start::Slot { slot: trial.slot, version_counter, on_trial: true },
                    stored: next,
                    report: Some(status(UpdateState::Trial, trial.slot, version_counter)),
                };
            }
            (Found::Refused, _) => report = Some(status(UpdateState::RefusedSignature, trial.slot, trial.offered)),
            (Found::Verified { version_counter }, None) => report = Some(status(UpdateState::RefusedVersion, trial.slot, version_counter)),
            // It ran as often as it was allowed and was never confirmed.
            (Found::Verified { version_counter }, Some(_)) => {
                report = Some(status(UpdateState::ReturnedToPrevious, trial.slot, version_counter));
            }
        }
        next.trial = None;
    }
    let other = 1 - stored.active;
    let start = if let Some(version_counter) = above_floor(found(stored.active)) {
        Start::Slot { slot: stored.active, version_counter, on_trial: false }
    } else if let Some(version_counter) = (!stored.unproven).then(|| found(other)).and_then(above_floor) {
        // The kept image is gone and the other slot holds one that left the factory
        // there or was kept once, and is not older than anything that was kept.
        next.active = other;
        Start::Slot { slot: other, version_counter, on_trial: false }
    } else {
        Start::Recovery
    };
    Decision { start, stored: next, report }
}

/// Why [`offer`] did not name a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferRefusal {
    /// Older than an image that was kept.
    BelowFloor { offered: u32, floor: u32 },
    /// An image is on trial. It is confirmed or given up first.
    OnTrial,
    Unreadable,
}

/// An image with this version counter is on offer. Answers the slot it may be written
/// to, which is never the kept one.
pub fn offer(stored: &Stored, version_counter: u32) -> Result<u8, OfferRefusal> {
    if !stored.readable() {
        return Err(OfferRefusal::Unreadable);
    }
    if stored.trial.is_some() {
        return Err(OfferRefusal::OnTrial);
    }
    if version_counter < stored.floor {
        return Err(OfferRefusal::BelowFloor { offered: version_counter, floor: stored.floor });
    }
    Ok(1 - stored.active)
}

/// An offer [`offer`] would take is about to be written to the slot it names. What is
/// given back is to be stored **before the first byte of the image is written**: from
/// then on the slot counts as holding nothing proven, whatever becomes of the write.
pub fn receive(stored: Stored, version_counter: u32) -> Result<(Stored, u8), OfferRefusal> {
    let slot = offer(&stored, version_counter)?;
    Ok((Stored { unproven: true, ..stored }, slot))
}

/// The image on offer has been written to the slot [`offer`] named, after what
/// [`receive`] gave was stored. It will be started on trial, at most `starts` times,
/// from the next start on. `None` if [`offer`] would refuse it or `starts` is zero.
pub fn stage(stored: Stored, version_counter: u32, starts: u8) -> Option<(Stored, UpdateStatus)> {
    let slot = offer(&stored, version_counter).ok()?;
    if starts == 0 {
        return None;
    }
    let next = Stored { trial: Some(Trial { slot, starts_left: starts, offered: version_counter }), unproven: true, ..stored };
    Some((next, status(UpdateState::Verifying, slot, version_counter)))
}

/// The image `running` has completed a handshake with its node and passed its
/// self-test, or has not yet. An image on trial that has done both is kept: its slot
/// becomes the kept one, the floor rises to its version counter, and the other slot,
/// which now holds the image kept before it, counts as proven again. Anything else
/// changes nothing.
pub fn confirm(stored: Stored, running: Start, handshake: bool, self_test: bool) -> (Stored, Option<UpdateStatus>) {
    let (Start::Slot { slot, version_counter, on_trial: true }, Some(trial)) = (running, stored.trial) else {
        return (stored, None);
    };
    if !stored.readable() || trial.slot != slot || !(handshake && self_test) {
        return (stored, None);
    }
    let kept = Stored { active: slot, floor: stored.floor.max(version_counter), trial: None, unproven: false };
    (kept, Some(status(UpdateState::Kept, slot, version_counter)))
}

/// The image `running` on trial failed its self-test: the trial is over now, without
/// waiting for its starts to run out. The next start is the kept slot's, and the image
/// that gave up stays unproven. Anything but an image on trial changes nothing.
pub fn abandon(stored: Stored, running: Start) -> (Stored, Option<UpdateStatus>) {
    match (running, stored.trial) {
        (Start::Slot { slot, version_counter, on_trial: true }, Some(trial)) if stored.readable() && trial.slot == slot => {
            (Stored { trial: None, ..stored }, Some(status(UpdateState::ReturnedToPrevious, slot, version_counter)))
        }
        _ => (stored, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every stored state with small numbers, readable or not, and everything a verifier
    /// can find: which slots are asked about, in which order, and that the answer about a
    /// slot that was not asked about would have changed nothing.
    #[test]
    fn a_slot_is_checked_only_when_the_decision_turns_on_it() {
        let any = [Found::Refused, Found::Verified { version_counter: 1 }, Found::Verified { version_counter: 2 }, Found::Verified { version_counter: 3 }];
        let trials = (0..3).flat_map(|slot| (0..3).map(move |starts_left| Some(Trial { slot, starts_left, offered: 2 })));
        let trials: Vec<_> = trials.chain([None]).collect();
        let mut asked_none_one_two = [0; 3];
        for (active, unproven, trial) in (0..3).flat_map(|a| [false, true].map(|u| (a, u))).flat_map(|(a, u)| trials.iter().map(move |t| (a, u, *t))) {
            let stored = Stored { active, floor: 2, trial, unproven };
            for slots in any.iter().flat_map(|a| any.map(|b| [*a, b])) {
                let mut asked = Vec::new();
                let decision = at_start_asking(stored, |slot| {
                    asked.push(slot);
                    slots[slot as usize]
                });
                asked_none_one_two[asked.len()] += 1;
                let runs = |slot: u8| matches!(slots[slot as usize], Found::Verified { version_counter: 2.. });
                let expected = match trial {
                    _ if !stored.readable() => vec![],
                    Some(t) if t.starts_left > 0 && runs(t.slot) => vec![t.slot],
                    Some(t) => vec![t.slot, active],
                    None if runs(active) || unproven => vec![active],
                    None => vec![active, 1 - active],
                };
                assert_eq!(asked, expected, "{stored:?} {slots:?}");
                for other in (0..2).filter(|s| !asked.contains(s)) {
                    for answer in any {
                        let mut changed = slots;
                        changed[other as usize] = answer;
                        assert_eq!(at_start(stored, changed), decision, "{stored:?} {slots:?}");
                    }
                }
            }
        }
        assert!(asked_none_one_two.iter().all(|n| *n > 0), "{asked_none_one_two:?}");
    }

    /// There are two slots. The first number past them would be read out of bounds.
    #[test]
    fn a_trial_in_a_slot_that_does_not_exist_starts_the_recovery_image() {
        for active in 0..2 {
            for slot in 2..=u8::MAX {
                let stored = Stored { active, floor: 0, trial: Some(Trial { slot, starts_left: 1, offered: 1 }), unproven: true };
                assert!(!stored.readable(), "{slot}");
                assert_eq!(at_start(stored, [Found::Verified { version_counter: 1 }; 2]).start, Start::Recovery);
            }
        }
    }
}
