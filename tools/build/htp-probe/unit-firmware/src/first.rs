// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The first stage of a unit's start: which image runs (backlog B-3, a skeleton). It joins the rules and the two-copy store of
//! `os/rf/sensor-update` to a signature check. The check is the caller's ([`Verifier`]): **no key is chosen and none is here**.
//!
//! An image in a slot, a proposal: version counter (4 bytes, little-endian), length of the body (4), Ed25519 signature (64),
//! SLH-DSA-SHA2-128s signature (7,856), body. Both signatures cover what heqk's images have signed,
//! `SHA-256(LE64(version counter) || SHA-256(body))`, so neither the counter nor the body can be changed alone. The body is
//! firmware and bitstream together.
use boot_abi::{sha256, signed_message_input, ED25519_SIG_LEN, SLHDSA_SIG_LEN};
use sensor_ingest::UpdateStatus;
use sensor_update::store::{self, Read, Write, COPY_LEN};
use sensor_update::{at_start_asking, Decision, Found, OfferRefusal, Start, Stored};

pub const HEADER: usize = 8 + ED25519_SIG_LEN + SLHDSA_SIG_LEN;

/// Whether **both** signatures over `message` hold.
pub trait Verifier {
    fn holds(&self, message: &[u8; 32], ed25519: &[u8; ED25519_SIG_LEN], slhdsa: &[u8; SLHDSA_SIG_LEN]) -> bool;
}

/// Where the two copies of the state are kept. A write goes to one of them and leaves the other alone.
pub trait Store {
    fn read(&self) -> [[u8; COPY_LEN]; 2];
    fn write(&mut self, write: &Write);
}

/// What a slot holds. The counter and the length are believed only if the signatures hold; until then the length only has to
/// lie inside the slot.
pub fn found(slot: &[u8], verifier: &impl Verifier) -> Found {
    let read = || {
        let (counter, rest) = slot.split_first_chunk::<4>()?;
        let (len, rest) = rest.split_first_chunk::<4>()?;
        let (ed25519, rest) = rest.split_first_chunk()?;
        let (slhdsa, rest) = rest.split_first_chunk()?;
        let body = rest.get(..usize::try_from(u32::from_le_bytes(*len)).ok()?).filter(|b| !b.is_empty())?;
        let version_counter = u32::from_le_bytes(*counter);
        let message = sha256::digest(&signed_message_input(version_counter.into(), &sha256::digest(body)));
        verifier.holds(&message, ed25519, slhdsa).then_some(Found::Verified { version_counter })
    };
    read().unwrap_or(Found::Refused)
}

/// What to start. A slot is checked only when the decision turns on it, so a damaged image in the other one is not noticed. What the decision has to remember is stored when this returns; if it cannot be, the recovery image starts.
pub fn choose(store: &mut impl Store, slots: [&[u8]; 2], verifier: &impl Verifier) -> Decision {
    let Some((stored, settled)) = load(store) else {
        // nothing that this code wrote: no slot is trusted, and nothing is written over it
        return Decision { start: Start::Recovery, stored: Stored::first(0), report: None };
    };
    let decision = at_start_asking(stored, |slot| slots.get(slot as usize).map_or(Found::Refused, |s| found(s, verifier)));
    // a state that only one copy holds is written once more, so that either may be lost
    if (decision.stored != stored || !settled) && !keep(store, &decision.stored) {
        return Decision { start: Start::Recovery, stored, report: None };
    }
    decision
}

/// An image with this counter is on offer: the slot it may be written to, which holds nothing proven from now on. That is
/// stored when this returns, so before the first byte is written.
pub fn begin(store: &mut impl Store, version_counter: u32) -> Result<u8, Refused> {
    let (stored, _) = load(store).ok_or(Refused::Store)?;
    let (marked, slot) = sensor_update::receive(stored, version_counter).map_err(Refused::Offer)?;
    (marked == stored || keep(store, &marked)).then_some(slot).ok_or(Refused::Store)
}

/// The image [`begin`] named a slot for is whole in it. It is started on trial, at most `starts` times, from the next start on.
pub fn finish(store: &mut impl Store, version_counter: u32, starts: u8) -> Result<UpdateStatus, Refused> {
    let (stored, _) = load(store).ok_or(Refused::Store)?;
    let (staged, status) = sensor_update::stage(stored, version_counter, starts).ok_or(Refused::NotStaged)?;
    keep(store, &staged).then_some(status).ok_or(Refused::Store)
}

/// Both, for an image that is at hand: `write` puts it into the slot it is given and says whether it could.
pub fn take(store: &mut impl Store, version_counter: u32, starts: u8, write: impl FnOnce(u8) -> bool) -> Result<UpdateStatus, Refused> {
    let slot = begin(store, version_counter)?;
    if !write(slot) {
        return Err(Refused::Write);
    }
    finish(store, version_counter, starts)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    Offer(OfferRefusal),
    /// The state could not be read, or not be written.
    Store,
    Write,
    /// No starts, or an image that would not be taken any more.
    NotStaged,
}

/// The running image has, or has not, completed a handshake and passed its self-test. Answers what to tell the node.
pub fn confirm(store: &mut impl Store, running: Start, handshake: bool, self_test: bool) -> Option<UpdateStatus> {
    let (stored, _) = load(store)?;
    let (kept, status) = sensor_update::confirm(stored, running, handshake, self_test);
    status.filter(|_| keep(store, &kept))
}

/// The running image failed its self-test: if it is on trial, the trial is over now. Answers what to tell the node.
pub fn give_up(store: &mut impl Store, running: Start) -> Option<UpdateStatus> {
    let (stored, _) = load(store)?;
    let (next, status) = sensor_update::abandon(stored, running);
    status.filter(|_| keep(store, &next))
}

fn load(store: &impl Store) -> Option<(Stored, bool)> {
    let [a, b] = store.read();
    match store::load([&a, &b]) {
        Read::Loaded(l) => Some((l.stored, l.settled)),
        Read::Nothing | Read::Contradiction => None,
    }
}

/// Whether the state is in the store now: it is read back.
fn keep(store: &mut impl Store, state: &Stored) -> bool {
    let [a, b] = store.read();
    let Ok(write) = store::next(&store::load([&a, &b]), state) else { return false };
    store.write(&write);
    load(store).is_some_and(|(s, _)| s == *state)
}
