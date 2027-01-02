// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! How far a time is to be trusted, and what may rely on it (ADR 0101 D5 and D6).
//!
//! A bound and trust are two things: a forged answer can state a very small error. So an
//! answer gives the clock a bound only once it is **confirmed**:
//!
//! 1. two sources that do not come the same way agree, or
//! 2. the answer was checked cryptographically and is tied to a fresh question, or
//! 3. the owner says so.
//!
//! ## The bound of two that agree
//!
//! It holds everything that either of the two allows, not only what both allow. One of
//! them may be false and still agree: a false answer can be placed at the very edge of
//! what the other one leaves open. With the narrower bound, the clock could be set to
//! where the true time is not, and be called confirmed. This way the true time is inside the bound
//! as long as **one** of the two was true.
//!
//! For the same reason an answer that is not confirmed never moves a confirmed clock,
//! however well it fits, and the clock's own running on is not a second source.

use crate::{Clock, Config, ConfigError, Reading, Refusal, Source, Stamp, State, Taken, UNBOUNDED};

/// How far a time is to be trusted. The first three are the event store's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trust {
    /// There is no time.
    Unknown,
    /// The board's own clock, and nothing else.
    Own,
    /// From outside by one way, and nothing else says the same. A satellite receiver
    /// alone is here too.
    Network,
    Confirmed,
}

/// What the caller checked about an answer, beyond its being the answer to its question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vouch {
    Nothing,
    /// It is signed by a key the caller trusts, and the signature covers a fresh question.
    SignedAndFresh,
    /// For the board's own clock: it kept running, and it was last set from a confirmed
    /// time. One set from the network alone only repeats what the network said.
    KeptFromConfirmed,
}

/// What a source said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub wall_us: u64,
    /// How far off it may be, with the way from the question to its arrival.
    pub uncertainty_us: u64,
    pub source: Source,
    pub vouch: Vouch,
}

/// The ways that are not each other's. Two servers asked over one line come the same way.
const WAYS: usize = 3;

fn way(source: Source) -> Option<usize> {
    match source {
        Source::Sntp | Source::Ptp => Some(0),
        Source::Gnss => Some(1),
        Source::Rtc => Some(2),
        Source::Owner | Source::Node | Source::None => None,
    }
}

/// What came of an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The clock was set, with a bound.
    Confirmed(Taken),
    /// Confirmed as well, and the clock did not need it or refused the step.
    NotTaken(Refusal),
    /// Kept to be compared with the next one that comes another way. The clock has an
    /// estimate at best, or stays as it was confirmed before.
    Waiting,
    /// What came by another way says something else. Nothing is confirmed by it.
    Disagrees,
    /// It names no source, states no bound, or is the time of a node, which has no date.
    Unusable,
}

/// Has a moment passed?
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passed {
    Yes,
    No,
    /// The time is not confirmed, or the moment is inside its bound. Nothing may be
    /// deleted, expire or be let in on this.
    CannotTell,
}

/// A clock that takes a bound from confirmed time only.
#[derive(Debug, Clone)]
pub struct TrustedClock {
    clock: Clock,
    /// The last answer that came each way, and when.
    last: [Option<(u64, Answer)>; WAYS],
}

impl TrustedClock {
    pub fn new(cfg: Config) -> Result<Self, ConfigError> {
        Ok(TrustedClock { clock: Clock::new(cfg)?, last: [None; WAYS] })
    }

    pub fn clock(&self) -> &Clock {
        &self.clock
    }

    pub fn trust(&self) -> Trust {
        match (self.clock.state(), self.clock.source()) {
            (State::Synchronised, _) => Trust::Confirmed,
            (State::Never, _) => Trust::Unknown,
            (State::Provisional, Source::Rtc) => Trust::Own,
            (State::Provisional, _) => Trust::Network,
        }
    }

    /// The stamp of an event, and how far it is to be trusted. Both go into a record and
    /// are never changed there later (D7).
    pub fn stamp(&self, mono_us: u64, measured_within_us: u32) -> (Stamp, Trust) {
        (self.clock.stamp(mono_us, measured_within_us), self.trust())
    }

    /// Whether `wall_us` has passed at `mono_us`, for something that deletes, expires or
    /// lets somebody in.
    pub fn passed(&self, mono_us: u64, wall_us: u64) -> Passed {
        // only a confirmed clock has an interval
        match self.clock.stamp(mono_us, 0).interval() {
            Some(now) if now.earliest_us > wall_us => Passed::Yes,
            Some(now) if now.latest_us < wall_us => Passed::No,
            _ => Passed::CannotTell,
        }
    }

    /// A source answered, at `mono_us` on this device's clock.
    pub fn offer(&mut self, mono_us: u64, answer: Answer) -> Outcome {
        if answer.uncertainty_us == UNBOUNDED {
            return Outcome::Unusable;
        }
        if answer.source == Source::Owner {
            return self.owner(mono_us, answer);
        }
        let Some(way) = way(answer.source) else { return Outcome::Unusable };
        if way == 0 && answer.vouch == Vouch::SignedAndFresh {
            return self.confirmed(mono_us, answer.wall_us, answer.uncertainty_us, answer.source);
        }
        if answer.source == Source::Rtc && answer.vouch != Vouch::KeptFromConfirmed {
            // it may repeat what the network said, so it stands beside nothing
            self.estimate(mono_us, answer);
            return Outcome::Waiting;
        }

        let (mut best, mut others) = (None::<(u64, u64, Source)>, false);
        for (_, other) in self.last.iter().enumerate().filter(|(i, _)| *i != way) {
            let Some((at_us, other)) = *other else { continue };
            others = true;
            let Some((wall_us, within_us)) = self.both(mono_us, &answer, at_us, &other) else { continue };
            if best.is_none_or(|b| within_us < b.1) {
                let source = if answer.uncertainty_us <= other.uncertainty_us { answer.source } else { other.source };
                best = Some((wall_us, within_us, source));
            }
        }
        self.last[way] = Some((mono_us, answer));
        match best {
            Some((wall_us, within_us, source)) => self.confirmed(mono_us, wall_us, within_us, source),
            None => {
                self.estimate(mono_us, answer);
                if others { Outcome::Disagrees } else { Outcome::Waiting }
            }
        }
    }

    /// The time at `mono_us` that holds all that either answer allows, if they agree. The
    /// older one is carried forward on this device's clock and widened by its drift.
    fn both(&self, mono_us: u64, new: &Answer, at_us: u64, old: &Answer) -> Option<(u64, u64)> {
        let elapsed = mono_us.checked_sub(at_us)?;
        let ends = |wall: u64, within: u64| Some((wall.saturating_sub(within), wall.checked_add(within)?));
        let a = ends(new.wall_us, new.uncertainty_us)?;
        let b = ends(old.wall_us.checked_add(elapsed)?, old.uncertainty_us.checked_add(self.clock.config().drift_over(elapsed))?)?;
        if a.0 > b.1 || b.0 > a.1 {
            return None;
        }
        let (low, high) = (a.0.min(b.0), a.1.max(b.1));
        let middle = low + (high - low) / 2;
        Some((middle, high - middle))
    }

    fn confirmed(&mut self, mono_us: u64, wall_us: u64, uncertainty_us: u64, source: Source) -> Outcome {
        match self.clock.offer(mono_us, Reading { wall_us, uncertainty_us, source, authenticated: true }) {
            Ok(taken) => Outcome::Confirmed(taken),
            Err(refusal) => Outcome::NotTaken(refusal),
        }
    }

    /// An estimate with no bound, while there is nothing better. The board's own clock
    /// does not take the place of what came from outside.
    fn estimate(&mut self, mono_us: u64, a: Answer) {
        if a.source == Source::Rtc && self.trust() == Trust::Network {
            return;
        }
        // refused by a clock that is confirmed, which is what is wanted
        let _ = self.clock.offer(mono_us, Reading { wall_us: a.wall_us, uncertainty_us: a.uncertainty_us, source: a.source, authenticated: false });
    }

    /// The owner's word stands against everything else: a clock it contradicts starts
    /// again from it, however large the step, and what the other ways said is let go.
    fn owner(&mut self, mono_us: u64, a: Answer) -> Outcome {
        let now = self.clock.stamp(mono_us, 0);
        let apart = now.wall_us.map(|wall| wall.abs_diff(a.wall_us));
        let contradicts = self.trust() == Trust::Confirmed && apart.is_some_and(|d| d > now.uncertainty_us.saturating_add(a.uncertainty_us));
        if contradicts {
            self.clock.forget();
            self.last = [None; WAYS];
        }
        self.confirmed(mono_us, a.wall_us, a.uncertainty_us, Source::Owner)
    }
}

#[cfg(test)]
#[path = "trust_tests.rs"]
mod tests;
