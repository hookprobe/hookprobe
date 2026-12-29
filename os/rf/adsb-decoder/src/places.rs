// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! From the frames of several aircraft to a place for each.
//!
//! A position report holds the low bits of a place, and [`cpr::global`] needs one even
//! and one odd report **of the same aircraft**, received close together. A receiver
//! hands over the frames of every aircraft in range mixed. A [`Keeper`] holds each
//! sender's last even and last odd report, and with every position report says the place
//! it gives with the sender's last report of the other format, or that there is none yet.
//!
//! - **A pair is two reports of one sender, one of each format, no further apart than
//!   [`Setup::pair_within_ms`].** The sources give [`cpr::PAIR_MAX_SECONDS`]; the times
//!   are the receiver's.
//! - The place is the one the report just handed in gives, as [`cpr::global`] says.
//! - Only pairs are used. A single report beside the sender's last place
//!   ([`cpr::local`]) would give a place sooner after a lost frame; it is right only
//!   while the aircraft is near that place, and this keeper does not judge that.
//!
//! What comes out is a claim, as everything from [`cpr`] is: a pair of frames from a
//! sender that moved far between them, or two transmitters under one address, gives a
//! place on the globe that is wrong. Holding it against the sender's next place is what
//! [`crate::track`] is for, and [`sighting`] is what its tracker of several senders is
//! handed.
//!
//! # What it holds, and for how long
//!
//! The sender's 24-bit address, whether it is a transponder, and two reports of 35 bits.
//! They are wiped when the sender has not sent a position report for
//! [`Setup::forget_after_ms`], or when the table is full and it is the one heard longest
//! ago. No address leaves, and the keeper prints counts only.

use crate::cpr::{self, Coded};
use crate::track::{Place, Sighting};
use crate::{Message, Sender, Squitter};

/// What the keeper is held to. No default: the times are the caller's to state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Setup {
    /// An even and an odd report no further apart than this are a pair.
    pub pair_within_ms: u64,
    /// A sender with no position report for longer than this is forgotten.
    pub forget_after_ms: u64,
}

/// What a position report gave.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placed {
    /// The place this report gives with the sender's last report of the other format.
    Place(Place),
    /// No report of the other format from this sender within the time.
    Waiting,
    /// There is one, and the two give no place: the sources say to wait for another pair.
    NoPair,
}

/// Running counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Position reports taken.
    pub reports: u64,
    pub places: u64,
    pub waiting: u64,
    pub no_pair: u64,
    /// Reports received before one already handed in: not taken.
    pub out_of_order: u64,
    pub forgotten: u64,
    /// Senders wiped because the table was full. Each costs that sender a pair.
    pub evicted: u64,
}

/// The number a sender is told apart by: its address, and one bit more for a sender that
/// is not a transponder, so that the two kinds are never paired with each other.
pub fn key(squitter: &Squitter) -> u32 {
    squitter.address & 0x00FF_FFFF | (matches!(squitter.sender, Sender::Other) as u32) << 24
}

/// What [`crate::track::Tracker`] is handed for a place the keeper gave for `squitter`,
/// received at `at_ms`. The key is [`key`]: compared by the tracker, wiped when the
/// sender has not been heard for its set time, and never handed on.
pub fn sighting(squitter: &Squitter, place: Place, at_ms: u64) -> Sighting {
    Sighting { key: key(squitter), place, at_ms }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Held {
    key: u32,
    /// The last even and the last odd report, each with when it was received.
    last: [Option<(Coded, u64)>; 2],
    at_ms: u64,
    placed: u64,
}

/// The last even and odd position report of up to `N` senders.
#[derive(Clone, PartialEq, Eq)]
pub struct Keeper<const N: usize> {
    setup: Setup,
    held: [Option<Held>; N],
    now_ms: u64,
    placed: u64,
    stats: Stats,
}

impl<const N: usize> core::fmt::Debug for Keeper<N> {
    /// Counts only: the addresses and reports held are not printed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keeper").field("senders", &self.senders()).field("now_ms", &self.now_ms).field("stats", &self.stats).finish()
    }
}

impl<const N: usize> Keeper<N> {
    /// `None` for a table of no place.
    pub fn new(setup: Setup) -> Option<Self> {
        (N > 0).then_some(Keeper { setup, held: [None; N], now_ms: 0, placed: 0, stats: Stats::default() })
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// How many senders are held.
    pub fn senders(&self) -> usize {
        self.held.iter().flatten().count()
    }

    /// One frame that was read, received at `at_ms` on the receiver's clock.
    ///
    /// `None` for a frame that is no airborne position report, and for one received
    /// before a frame already handed in (counted): neither changes anything else.
    pub fn frame(&mut self, squitter: &Squitter, at_ms: u64) -> Option<Placed> {
        let Message::AirbornePosition(report) = squitter.message else { return None };
        if at_ms < self.now_ms {
            self.stats.out_of_order += 1;
            return None;
        }
        self.now_ms = at_ms;
        self.stats.reports += 1;
        for slot in self.held.iter_mut() {
            if slot.is_some_and(|h| at_ms - h.at_ms > self.setup.forget_after_ms) {
                *slot = None;
                self.stats.forgotten += 1;
            }
        }
        let key = key(squitter);
        let at = match self.held.iter().position(|h| h.is_some_and(|h| h.key == key)) {
            Some(at) => at,
            None => {
                let at = self.held.iter().position(Option::is_none).unwrap_or_else(|| {
                    self.stats.evicted += 1;
                    let oldest = self.held.iter().flatten().map(|h| (h.at_ms, h.placed)).min();
                    self.held.iter().position(|h| h.map(|h| (h.at_ms, h.placed)) == oldest).unwrap_or(0)
                });
                self.held[at] = Some(Held { key, last: [None; 2], at_ms, placed: self.placed });
                self.placed += 1;
                at
            }
        };
        let held = self.held[at].as_mut()?;
        let coded = report.coded;
        held.last[coded.odd as usize] = Some((coded, at_ms));
        held.at_ms = at_ms;
        let other = held.last[!coded.odd as usize].filter(|(_, then)| at_ms - then <= self.setup.pair_within_ms);
        let placed = match other {
            None => Placed::Waiting,
            Some((other, _)) => {
                let (even, odd) = if coded.odd { (other, coded) } else { (coded, other) };
                cpr::global(even, odd, coded.odd).map_or(Placed::NoPair, Placed::Place)
            }
        };
        match placed {
            Placed::Place(_) => self.stats.places += 1,
            Placed::Waiting => self.stats.waiting += 1,
            Placed::NoPair => self.stats.no_pair += 1,
        }
        Some(placed)
    }
}
