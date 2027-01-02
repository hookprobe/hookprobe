// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

//! Messages from a form on a website that heqk serves (ADR 0097 A2): checked, limited, kept sealed, deleted in time.
//!
//! ```text
//! Said::read   form -> checked fields, in a process that has nothing else        Said::take   its bytes, checked again
//! accept       hidden field? -> limits -> seal -> a free place in the store -> Thanks
//! list         the times only          sealed   the sealed bytes; Message::read when the owner's key has opened them
//! answered, delete, tidy
//! door         before all that: who gets a place to send a form, and how many programs start to read them
//! ```
//!
//! [`keys`] (feature `keys`) closes the messages and opens them for the owner. The crate has no clock, no random numbers and no store of its own: the caller gives them.
//!
//! **Memory:** an [`Inbox`] takes what it needs once, in [`Opening::new`]. Whatever else is taken is given back before a call ends, so a kernel
//! whose memory never comes back can lend a place for it. All of it together stays below 200 KiB, also with 4,852 messages.
//!
//! What a power cut may do, and how the store is laid out, is in [`store`](Store).

#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

extern crate alloc;

pub mod door;
mod form;
#[cfg(feature = "keys")]
pub mod keys;
mod limits;
mod store;

pub use form::{Field, Message, Said, FORM, HIDDEN, MOST};
pub use limits::{ALL_DAY, ALL_HOUR, SENDER_DAY, SENDER_HOUR};
pub use store::{Answered, BadStore, Entry, Opening, Store, BLOCK, SEALING, SLOT_BLOCKS};

use alloc::vec::Vec;
use core::net::IpAddr;
use limits::Limits;
use store::Slots;

const HOUR: u64 = 3600;
const DAY: u64 = 24 * 3600;
/// A message is deleted so long after it was answered,
pub const AFTER_ANSWER: u64 = 90 * DAY;
/// and so long after it came in at the latest.
pub const AT_THE_LATEST: u64 = 365 * DAY;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Time {
    /// Seconds since the start. Never goes back.
    pub up: u64,
    /// Seconds since 1970. `None`: the clock is not trusted. Then nothing is deleted by its age. The same holds for a clock that has just
    /// been set or has jumped: [`Inbox`] believes it only when it has gone on evenly for an hour.
    pub clock: Option<u64>,
}

/// Closes a message so that only the owner can open it.
pub trait Seal {
    /// `id` has to be bound to it, so that nobody can exchange two messages. `None`: it did not work.
    fn seal(&mut self, id: u64, message: &[u8]) -> Option<Vec<u8>>;
    /// Which key pair it closes with. A later one has a higher number.
    fn generation(&self) -> u32;
}

/// What to tell the sender.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    /// It is stored. Or a robot filled in the hidden field, and nothing is stored.
    Thanks,
    /// This has to be corrected.
    TryAgain(Field),
    /// Nothing is wrong with the message, but it was not stored.
    Busy(Why),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// This sender has written [`SENDER_HOUR`] messages within an hour.
    Sender,
    /// All together have written too many.
    Everybody,
    /// No place is left. Nothing is ever overwritten.
    Full,
    /// It could not be sealed or written.
    Failed,
}

/// What became of `answered` and `delete`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Done {
    Yes,
    /// There is no such message.
    Unknown,
    /// The store did not take it. [`Inbox::tidy`] finishes a deletion that was begun; mark an answer again.
    Failed,
}

pub struct Inbox<S> {
    slots: Slots<S>,
    limits: Limits,
    /// The clock less the time since the start, and since when it has gone on evenly.
    clock: Option<(i128, u64)>,
}

/// So many seconds the clock may be corrected between two looks at it.
const CORRECTION: u128 = 60;

impl<S: Store> Opening<S> {
    pub fn done(self) -> Result<(Inbox<S>, usize), BadStore> {
        let (slots, limits, damaged) = self.slots()?;
        Ok((Inbox { slots, limits, clock: None }, damaged))
    }
}

impl<S: Store> Inbox<S> {
    /// Reads all of the store, once. `apart`: so many blocks a torn write may hurt; 1 when it hurts only its own. Always the same number.
    /// The number that comes back: places that were damaged or half written, and are wiped now.
    pub fn open(store: S, apart: u32) -> Result<(Self, usize), BadStore> {
        Opening::new(store, apart)?.done()
    }

    /// The time, if it can be believed. A wrong one would delete messages that nobody has read, or keep them for years.
    fn believed(&mut self, now: Time) -> Option<u64> {
        let Some(clock) = now.clock else {
            self.clock = None;
            return None;
        };
        let ahead = i128::from(clock).saturating_sub(i128::from(now.up));
        let since = match self.clock {
            Some((was, since)) if was.abs_diff(ahead) <= CORRECTION => since,
            _ => now.up,
        };
        self.clock = Some((ahead, since));
        (now.up.saturating_sub(since) >= HOUR).then_some(clock)
    }

    /// What the form said. `from`: `None` if the sender is not known. `random`: a new number for each call.
    pub fn accept(&mut self, said: &Said, from: Option<IpAddr>, now: Time, random: u32, seal: &mut impl Seal) -> Answer {
        let message = match said {
            Said::Message(message) => message,
            Said::Robot => return Answer::Thanks,
            Said::Wrong(field) => return Answer::TryAgain(*field),
        };
        if let Err(why) = self.limits.ask(from, now.up) {
            return Answer::Busy(why);
        }
        let Some(id) = self.slots.room(random) else { return Answer::Busy(Why::Full) };
        let Some(sealed) = seal.seal(id, &message.write()) else { return Answer::Busy(Why::Failed) };
        let clock = self.believed(now);
        if !self.slots.add(id, clock, seal.generation(), &sealed) {
            return Answer::Busy(Why::Failed);
        }
        self.limits.count(from, now.up);
        Answer::Thanks
    }

    /// The newest first. Only times: who wrote and what is sealed.
    pub fn list(&self) -> Vec<Entry> {
        self.slots.list()
    }

    /// The newest of those that came before `id`, and so a page of them without the memory for all. Begin with `u64::MAX`.
    pub fn before(&self, id: u64) -> Option<Entry> {
        self.slots.before(id)
    }

    /// The sealed bytes, as [`Seal::seal`] made them. `None`: there is no such message, or it cannot be read.
    pub fn sealed(&mut self, id: u64) -> Option<Vec<u8>> {
        self.slots.sealed(id)
    }

    /// The time of the first answer counts.
    pub fn answered(&mut self, id: u64, now: Time) -> Done {
        let clock = self.believed(now);
        self.slots.answered(id, clock)
    }

    /// At once. All its bytes are written over with zeros.
    pub fn delete(&mut self, id: u64) -> Done {
        self.slots.delete(id)
    }

    /// The highest generation of a key pair that a message here was closed with; 0: there is no message.
    pub fn newest_key(&self) -> u32 {
        self.slots.newest_key()
    }

    /// Deletes up to `most` messages of key pairs BEFORE this generation: nobody can open them any more. Never those of a later one: if there is
    /// one, the key that is there is an old copy. `true`: nothing of them is left. Call it at the start and after a new pair, until it says so.
    pub fn give_up(&mut self, before: u32, most: usize) -> bool {
        self.slots.give_up(before, most)
    }

    /// Call it every few minutes: it deletes what is too old, forgets the addresses of the last hour, and finishes what a full or failing store
    /// left undone. `false`: something is still undone.
    pub fn tidy(&mut self, now: Time) -> bool {
        self.limits.forget(now.up);
        let clock = self.believed(now);
        self.slots.tidy(clock)
    }

    /// Whether messages are deleted by their age now. `false`: the clock is not trusted, or not yet for an hour.
    pub fn clock_is_good(&self, now: Time) -> bool {
        now.clock.is_some_and(|c| self.clock.is_some_and(|(ahead, since)| {
            ahead.abs_diff(i128::from(c).saturating_sub(i128::from(now.up))) <= CORRECTION && now.up.saturating_sub(since) >= HOUR
        }))
    }

    /// How many places are taken, and how many messages there is room for.
    pub fn taken(&self) -> (usize, usize) {
        self.slots.taken()
    }

    /// Give the store back, for example to open it again.
    pub fn close(self) -> S {
        self.slots.store
    }
}
