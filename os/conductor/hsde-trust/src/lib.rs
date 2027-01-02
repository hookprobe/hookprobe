// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The door of HSDE: who may ask what, and the record of it (`docs/design/hsde-architecture-2026-12-29.md`, sections 2 and 7).
//!
//! [`Door::ask`] is the one way to a [`Right`] for a person. Four things hold for it:
//!
//! - **The tenant comes from the sign-in.** A question has no field for it, so nobody can ask for another one.
//! - **What is not allowed is refused.** [`Policy::NOBODY`] is where a policy begins; each kind is opened for a role and those above it.
//! - **No right without a record.** Who asked, in which form, for which kinds and which time is an event itself ([`Kind::Question`]), and so is a
//!   refusal. When the record finds no room there is no right either: [`No::Unrecorded`]. What the question looked for is not in the
//!   record, because that could be somebody's address.
//! - **The right is for what was asked.** It opens only the kinds and the time in the record, and not the devices that the owner has erased.
//!
//! **One person cannot hold the others up, nor fill the disk with records:** each has [`EACH`] questions a minute, and the first above that is
//! recorded, not each. [`PEOPLE`] people can ask in the same minute.
//!
//! **Not covered:** the record waits in memory like any ordinary event, up to a minute, so a power cut can cost the last of them. A right can be used
//! more than once while the caller keeps it; the service asks again for each question. Whether the sign-in is genuine is decided before this.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use hsde_query::Right;
use hsde_store::intake::{Clock, Event, Intake, Kind, Taken, Writer};

/// Questions of one person in [`MINUTE`], refused ones included.
pub const EACH: u8 = 30;
/// People who can ask in the same minute.
pub const PEOPLE: usize = 8;
/// In milliseconds.
pub const MINUTE: u64 = 60_000;

const KINDS: usize = Kind::ALL.len();

/// The roles of ADR 0008 inside one tenant, with the numbers of the sign-in chain (ADR 0092). Each includes the ones before it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Role {
    Viewer = 1,
    Analyst = 2,
    Responder = 3,
    /// `tenant-admin`
    Admin = 4,
}

/// Which role a kind of event needs at least.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy([Option<Role>; KINDS]);

impl Policy {
    pub const NOBODY: Policy = Policy([None; KINDS]);

    /// The same with this kind open for the role and those above it.
    pub fn open(mut self, kind: Kind, role: Role) -> Policy {
        if let Some(to) = self.0.get_mut(kind as usize - 1) {
            *to = Some(role);
        }
        self
    }
    /// **Decided by the operator, 2027-01-02.** Alerts, actions and connections for everybody who may look; names of places, which are personal
    /// data, for an analyst; who signed in and who asked for the admin.
    pub fn standard() -> Policy {
        let all = [(Kind::Detection, Role::Viewer), (Kind::Action, Role::Viewer), (Kind::Flow, Role::Viewer), (Kind::Name, Role::Analyst), (Kind::SignIn, Role::Admin), (Kind::Question, Role::Admin)];
        all.into_iter().fold(Policy::NOBODY, |p, (kind, role)| p.open(kind, role))
    }
    pub fn may(&self, role: Role, kind: Kind) -> bool {
        self.0.get(kind as usize - 1).copied().flatten().is_some_and(|least| role >= least)
    }
}

/// Who asks: from the session, never from the question.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    pub tenant: u16,
    /// The number of the person in the tenant's sign-in chain; 0 is the owner key.
    pub person: u64,
    /// The role that counts now, also a lent one.
    pub role: Role,
}

/// How a question is put.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Form {
    Count = 1,
    List = 2,
    Pairs = 3,
}

/// What is asked. For pairs: the kinds of both halves, and the time from where the first may lie.
#[derive(Clone, Copy, Debug)]
pub struct Asked<'a> {
    pub form: Form,
    pub kinds: &'a [Kind],
    /// `from <= occurred < to`, in milliseconds since 1970.
    pub from: u64,
    pub to: u64,
}

/// The device's times.
#[derive(Clone, Copy, Debug)]
pub struct When {
    /// Milliseconds since the device started.
    pub now: u64,
    /// Milliseconds since 1970, and how far that is to be trusted. 0 and [`Clock::Unknown`] belong together.
    pub occurred: u64,
    pub clock: Clock,
}

/// Why there is no right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    /// No kind, or an empty time. Nothing is recorded, as nothing was asked.
    Question,
    /// A kind that this role may not see.
    Role,
    /// This person, or too many people, asked too often in this minute.
    Often,
    /// The record found no room. Save, and ask again.
    Unrecorded,
}

/// What became of a question, as its record says it: the first number of the event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    Allowed = 1,
    Role = 2,
    /// The first above the limit in this minute. Others may have followed.
    Often = 3,
    /// The same, because [`PEOPLE`] others asked in this minute.
    Full = 4,
}

/// What a record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub outcome: Outcome,
    pub form: Form,
    /// A bit for each kind, the lowest for the kind with number 1.
    pub kinds: u8,
    pub role: Role,
    pub person: u64,
    /// The time asked for, in whole seconds since 1970 and never shorter than it was. `u32::MAX`: later than that number can say, or without an end.
    pub from: u32,
    pub to: u32,
}

impl Record {
    /// | Number | |
    /// |---|---|
    /// | 0, 1, 2, 3 | outcome, form, kinds, role |
    /// | 4, 5 | person, lower and upper half |
    /// | 6, 7 | from, to |
    fn body(&self) -> [u32; 8] {
        let (low, high) = (self.person as u32, (self.person >> 32) as u32);
        [self.outcome as u32, self.form as u32, self.kinds.into(), self.role as u32, low, high, self.from, self.to]
    }
    /// What an event says. `None`: it is no record of a question.
    pub fn read(e: &Event) -> Option<Record> {
        let [outcome, form, kinds, role, low, high, from, to] = e.body;
        Some(Record {
            outcome: [Outcome::Allowed, Outcome::Role, Outcome::Often, Outcome::Full].into_iter().find(|o| *o as u32 == outcome && e.kind == Kind::Question)?,
            form: [Form::Count, Form::List, Form::Pairs].into_iter().find(|f| *f as u32 == form)?,
            kinds: u8::try_from(kinds).ok()?,
            role: [Role::Viewer, Role::Analyst, Role::Responder, Role::Admin].into_iter().find(|r| *r as u32 == role)?,
            person: u64::from(low) | u64::from(high) << 32,
            from,
            to,
        })
    }
}

/// One person in the present minute.
#[derive(Clone, Copy)]
struct Seat {
    tenant: u16,
    person: u64,
    since: u64,
    asked: u8,
}

/// The door. One for each start of the device.
pub struct Door {
    policy: Policy,
    source: u8,
    start: u32,
    seq: u64,
    seats: [Option<Seat>; PEOPLE],
    /// When somebody was last recorded who found no seat.
    full: Option<u64>,
    missed: u64,
}

impl Door {
    /// `source`: the number under which its records come in; nobody else writes under it. `start`: the device's start number.
    pub const fn new(policy: Policy, source: u8, start: u32) -> Door {
        Door { policy, source, start, seq: 0, seats: [None; PEOPLE], full: None, missed: 0 }
    }

    /// Refusals since the start whose record found no room. Whoever shows the device's state shows them too.
    pub const fn missed(&self) -> u64 {
        self.missed
    }

    /// May this person ask this? With a right the record is in `intake`. `sources`: those that write for this tenant only, as in [`Right::new`]. `gone`: the
    /// devices of this tenant that the owner has erased ([`Right::without`]); an empty list only when there are none.
    pub fn ask<'g, const N: usize>(&mut self, intake: &mut Intake<N>, who: &Caller, what: &Asked, sources: &[u8], gone: &'g [u32], when: When) -> Result<Right<'g>, No> {
        if what.kinds.is_empty() || what.from >= what.to {
            return Err(No::Question);
        }
        match self.seat(who, when.now) {
            Ok(()) => {}
            Err(first) => {
                if let Some(outcome) = first {
                    self.record(intake, who, what, outcome, when);
                }
                return Err(No::Often);
            }
        }
        if !what.kinds.iter().all(|k| self.policy.may(who.role, *k)) {
            self.record(intake, who, what, Outcome::Role, when);
            return Err(No::Role);
        }
        if !self.record(intake, who, what, Outcome::Allowed, when) {
            return Err(No::Unrecorded);
        }
        Ok(Right::new(who.tenant, what.kinds, sources).without(gone).during(what.from, what.to))
    }

    /// Count this question. `Err`: too many, and what to record when it is the first time in this minute.
    fn seat(&mut self, who: &Caller, now: u64) -> Result<(), Option<Outcome>> {
        let over = |since: u64| now.saturating_sub(since) >= MINUTE;
        for s in &mut self.seats {
            if s.is_some_and(|s| over(s.since)) {
                *s = None;
            }
        }
        if let Some(s) = self.seats.iter_mut().flatten().find(|s| (s.tenant, s.person) == (who.tenant, who.person)) {
            let before = s.asked;
            s.asked = before.saturating_add(1);
            return if before < EACH { Ok(()) } else { Err((before == EACH).then_some(Outcome::Often)) };
        }
        if let Some(free) = self.seats.iter_mut().find(|s| s.is_none()) {
            *free = Some(Seat { tenant: who.tenant, person: who.person, since: now, asked: 1 });
            return Ok(());
        }
        let first = self.full.is_none_or(over);
        if first {
            self.full = Some(now);
        }
        Err(first.then_some(Outcome::Full))
    }

    fn record<const N: usize>(&mut self, intake: &mut Intake<N>, who: &Caller, what: &Asked, outcome: Outcome, when: When) -> bool {
        let seconds = |ms: u64| u32::try_from(ms).unwrap_or(u32::MAX);
        let record = Record {
            outcome,
            form: what.form,
            kinds: what.kinds.iter().fold(0, |all, k| all | 1 << (*k as u8 - 1)),
            role: who.role,
            person: who.person,
            from: seconds(what.from / 1000),
            to: seconds(what.to.div_ceil(1000)),
        };
        let writer = Writer::new(self.source, who.tenant, true, &[Kind::Question]);
        // its records are of several tenants. A loss does not say of whom it was, so there must never be one (`hsde_store::keeper::Trouble::Stranger`)
        if !intake.room(&writer, Kind::Question, 0) {
            self.missed = self.missed.saturating_add(u64::from(outcome != Outcome::Allowed));
            return false;
        }
        self.seq += 1;
        let event = Event { kind: Kind::Question, schema: 1, clock: when.clock, start: self.start, seq: self.seq, occurred: when.occurred, device: 0, body: record.body() };
        intake.take(&writer, &event.write(), when.now) == Taken::Kept
    }
}
