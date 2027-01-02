// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The first stage through the life of a made-up unit, with the images and TEST keys of `signed.rs`. Slots and state are in
//! memory. **No image is run:** an image here is a few bytes, and what is shown is which one would be started.
use crate::signed::{self, EACH, SIGNED};
use boot_abi::{ED25519_SIG_LEN, SLHDSA_SIG_LEN};
use sensor_ingest::UpdateState;
use sensor_update::store::{self, Read, Write, COPY_LEN};
use sensor_update::{Start, Stored};
use unit_firmware::first::{choose, confirm, give_up, take, Refused, Store, Verifier, HEADER};

const BODY: usize = 100;
pub const SLOT: usize = HEADER + BODY;
pub const STARTS: u8 = 3;

pub struct TestKeys;
impl Verifier for TestKeys {
    fn holds(&self, message: &[u8; 32], ed25519: &[u8; ED25519_SIG_LEN], slhdsa: &[u8; SLHDSA_SIG_LEN]) -> bool {
        // both, and the cheaper first
        signed::ed25519_holds(SIGNED, ed25519, message) && signed::slhdsa_holds(SIGNED, slhdsa, message)
    }
}

pub struct Memory {
    copies: [[u8; COPY_LEN]; 2],
    slots: [[u8; SLOT]; 2],
}

struct Copies<'a>(&'a mut [[u8; COPY_LEN]; 2]);
impl Store for Copies<'_> {
    fn read(&self) -> [[u8; COPY_LEN]; 2] {
        *self.0
    }
    fn write(&mut self, w: &Write) {
        if let Some(copy) = self.0.get_mut(w.copy as usize) {
            *copy = w.bytes;
        }
    }
}

/// Image `i` as it lies in a slot. Its version counter is `i`.
pub fn put(slot: &mut [u8; SLOT], i: usize) {
    slot[..4].copy_from_slice(&(i as u32).to_le_bytes());
    slot[4..8].copy_from_slice(&(BODY as u32).to_le_bytes());
    slot[8..HEADER].copy_from_slice(&SIGNED[64 + i * EACH..][..EACH]);
    slot[HEADER..].fill(i as u8);
}

impl Memory {
    /// As it leaves the factory: image 1 in slot 0, and nothing in slot 1.
    pub fn factory() -> Memory {
        let mut m = Memory { copies: [[0; COPY_LEN]; 2], slots: [[0; SLOT]; 2] };
        put(&mut m.slots[0], 1);
        if let Ok(w) = store::next(&Read::Nothing, &Stored::first(1)) {
            Copies(&mut m.copies).write(&w);
        }
        m
    }

    /// A start: the image that would run (none: recovery), whether on trial, and what the node is told.
    fn start(&mut self) -> (Start, Option<UpdateState>) {
        let d = choose(&mut Copies(&mut self.copies), [&self.slots[0], &self.slots[1]], &TestKeys);
        (d.start, d.report.map(|r| r.state))
    }

    /// Offers image `i` and writes it with the byte at `spoilt` changed.
    fn offer(&mut self, i: usize, spoilt: Option<usize>) -> Result<UpdateState, Refused> {
        let Memory { copies, slots } = self;
        take(&mut Copies(copies), i as u32, STARTS, |slot| {
            let slot = &mut slots[slot as usize];
            put(slot, i);
            if let Some(at) = spoilt {
                slot[at] ^= 1;
            }
            true
        })
        .map(|s| s.state)
    }

    fn confirm(&mut self, running: Start, handshake: bool, self_test: bool) -> Option<UpdateState> {
        confirm(&mut Copies(&mut self.copies), running, handshake, self_test).map(|s| s.state)
    }
}

const fn slot(slot: u8, version_counter: u32, on_trial: bool) -> Start {
    Start::Slot { slot, version_counter, on_trial }
}

/// Plays every scene in `m`, which has to be new, and calls `scene` with the name of each and whether it ended as it should.
pub fn play(m: &mut Memory, mut scene: impl FnMut(&'static str, bool)) {
    use UpdateState::*;
    scene("factory_image_starts", m.start() == (slot(0, 1, false), None));

    // one bit changed: in the version counter, the length, each signature, and the body
    for (name, at) in [("changed_counter_refused", 0), ("changed_length_refused", 4), ("changed_ed25519_refused", 8), ("changed_slhdsa_refused", HEADER - 1), ("changed_body_refused", HEADER + 50)] {
        let staged = m.offer(2, Some(at)) == Ok(Verifying);
        scene(name, staged && m.start() == (slot(0, 1, false), Some(RefusedSignature)));
    }

    let staged = m.offer(2, None) == Ok(Verifying);
    let (running, said) = m.start();
    scene("new_image_on_trial", staged && (running, said) == (slot(1, 2, true), Some(Trial)));
    let not_yet = m.confirm(running, true, false).is_none() && m.confirm(running, false, true).is_none();
    scene("kept_after_handshake_and_self_test", not_yet && m.confirm(running, true, true) == Some(Kept) && m.start() == (slot(1, 2, false), None));

    scene("older_image_not_taken", matches!(m.offer(1, None), Err(Refused::Offer(_))));

    let staged = m.offer(3, None) == Ok(Verifying);
    let trials = (0..STARTS).all(|_| m.start() == (slot(0, 3, true), Some(Trial)));
    scene("unconfirmed_trial_returns", staged && trials && m.start() == (slot(1, 2, false), Some(ReturnedToPrevious)));

    let staged = m.offer(3, None) == Ok(Verifying);
    let (running, _) = m.start();
    let gave_up = give_up(&mut Copies(&mut m.copies), running).map(|s| s.state) == Some(ReturnedToPrevious);
    scene("failed_self_test_returns_at_once", staged && gave_up && m.start() == (slot(1, 2, false), None));

    // genuine and older, put where the first stage looks: the kept image still runs, and if that is gone, not the older one
    put(&mut m.slots[0], 1);
    scene("older_image_passed_over", m.start() == (slot(1, 2, false), None));
    m.slots[1][HEADER] ^= 1;
    scene("recovery_and_not_a_rollback", m.start().0 == Start::Recovery);
    m.slots[1][HEADER] ^= 1;
    scene("kept_image_again", m.start() == (slot(1, 2, false), None));

    // one copy of the state lost, then both
    m.copies[0] = [0xFF; COPY_LEN];
    scene("one_copy_of_the_state_is_enough", m.start() == (slot(1, 2, false), None));
    m.copies[1] = [0xFF; COPY_LEN];
    scene("and_the_other_is_as_good", m.start() == (slot(1, 2, false), None));
    m.copies = [[0xFF; COPY_LEN]; 2];
    scene("no_state_starts_recovery", m.start().0 == Start::Recovery && m.copies == [[0xFF; COPY_LEN]; 2]);
}
pub const SCENES: u64 = 17;
