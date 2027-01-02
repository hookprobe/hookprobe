// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BENCH ONLY: two image slots and the two copies of the update state in plain memory, with the images and TEST keys of
//! `signed.rs`. What a board does for the calls of `unit_firmware::Board` that concern an update. No image is run.
use crate::scenes::{put, TestKeys, SLOT, STARTS};
use sensor_ingest::{UpdateState, UpdateStatus};
use sensor_update::store::{self, Read, Write, COPY_LEN};
use sensor_update::{Decision, OfferRefusal, Start, Stored};
use unit_firmware::first::{begin, choose, confirm, finish, give_up, Refused, Store};

const COPIES: usize = 2 * COPY_LEN;
pub const SIZE: usize = COPIES + 2 * SLOT;

pub struct Slots<M> {
    mem: M,
    /// The slot an image is being written to.
    open: Option<u8>,
    pub running: Start,
    /// What the self-test of an image on trial will say.
    pub self_test: bool,
}

struct Copies<'a>(&'a mut [u8]);
impl Store for Copies<'_> {
    fn read(&self) -> [[u8; COPY_LEN]; 2] {
        let mut c = [[0; COPY_LEN]; 2];
        c.as_flattened_mut().copy_from_slice(self.0);
        c
    }
    fn write(&mut self, w: &Write) {
        if let Some(copy) = self.0.as_chunks_mut::<COPY_LEN>().0.get_mut(w.copy as usize) {
            *copy = w.bytes;
        }
    }
}

impl<M: AsRef<[u8]> + AsMut<[u8]>> Slots<M> {
    /// `mem` is [`SIZE`] bytes and outlasts a restart.
    pub fn new(mem: M) -> Self {
        assert!(mem.as_ref().len() == SIZE);
        Slots { mem, open: None, running: Start::Recovery, self_test: true }
    }

    /// As it leaves the factory: image `i` in slot 0, and nothing in slot 1.
    pub fn factory(&mut self, i: usize) {
        self.mem.as_mut().fill(0);
        put(self.slot(0), i);
        if let Ok(w) = store::next(&Read::Nothing, &Stored::first(i as u32)) {
            self.copies().write(&w);
        }
    }

    fn copies(&mut self) -> Copies<'_> {
        Copies(&mut self.mem.as_mut()[..COPIES])
    }
    pub fn slot(&mut self, i: u8) -> &mut [u8; SLOT] {
        let (slots, _) = self.mem.as_mut()[COPIES..].as_chunks_mut();
        &mut slots[i as usize]
    }

    /// The first stage's decision at a start.
    pub fn start(&mut self) -> Decision {
        let (copies, slots) = self.mem.as_mut().split_at_mut(COPIES);
        let d = choose(&mut Copies(copies), [&slots[..SLOT], &slots[SLOT..]], &TestKeys);
        (self.running, self.open) = (d.start, None);
        d
    }

    pub fn begin(&mut self, version_counter: u32, length: u32) -> Option<UpdateStatus> {
        if length as usize > SLOT {
            return None;
        }
        let (state, slot) = match begin(&mut self.copies(), version_counter) {
            Ok(slot) => {
                self.open = Some(slot);
                (UpdateState::Offered, slot)
            }
            Err(Refused::Offer(OfferRefusal::BelowFloor { .. })) => (UpdateState::RefusedVersion, 0),
            Err(_) => return None,
        };
        Some(UpdateStatus { state, slot, version_counter })
    }

    pub fn write(&mut self, offset: u32, bytes: &[u8]) -> bool {
        let Some(slot) = self.open else { return false };
        let at = offset as usize;
        let to = self.slot(slot).get_mut(at..at + bytes.len());
        to.map(|to| to.copy_from_slice(bytes)).is_some()
    }

    pub fn end(&mut self, version_counter: u32) -> Option<UpdateStatus> {
        self.open.take()?;
        finish(&mut self.copies(), version_counter, STARTS).ok()
    }

    pub fn linked(&mut self) -> Option<UpdateStatus> {
        let (running, good) = (self.running, self.self_test);
        if good {
            confirm(&mut self.copies(), running, true, true)
        } else {
            give_up(&mut self.copies(), running)
        }
    }
}
