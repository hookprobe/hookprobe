// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Signing in, staying signed in, and approving changes (ADR 0092 D1, D5, D6).
//!
//! This ties two crates together: `heqk_passkey` says whether an answer of a passkey is genuine, `heqk_idlog` says who
//! belongs to a customer and what they may do. [`Desk`] remembers what each visitor was asked, so that every question
//! is answered at most once. It is meant for `el0-iam`, the isolated server that reads bytes from strangers. A
//! [`Session`] is meant for the kernel, which asks [`Session::check`] at every request.
//!
//! | A visitor wants to | Calls |
//! |---|---|
//! | sign in | [`Desk::ask_sign_in`], [`Desk::sign_in`] |
//! | change people, roles or keys | [`Desk::ask_change`], [`Desk::approve`] |
//! | give the admin role, which takes two admins | the same, then [`Desk::ask_second`], [`Desk::approve_second`] |
//! | enrol with an invitation, or add a passkey | [`Desk::ask_new_key`], [`Desk::new_key`], [`Desk::approve`] |
//! | do something dangerous, such as blocking | [`Desk::ask_confirm`], [`Desk::confirm`] |
//!
//! What the CALLER must do, because this crate cannot:
//! * give every browser a random visitor number before it signs in, in a cookie of its own, and a NEW session number
//!   after it has signed in;
//! * draw every challenge from a source that is known to be random, and refuse to go on without one;
//! * call [`Session::check`] with the present state at every request, and never keep its answer;
//! * after [`Desk::approve`]: keep the memory it returns, write the record, and only when the store says that it is kept
//!   call `Log::apply` and keep the memory again. When the store does not answer, write the same record again, also after
//!   a restart (keep the record with the memory);
//! * on [`Step::Second`]: the first admin has proven the change. Keep what [`Waiting::new`] makes of the record, one per
//!   customer, and show it to the other admins, with who last opened the account of the person who becomes admin and when
//!   (`Log::opened`). Any other change of the customer makes it void, so give it to [`Desk::approve`] while it waits;
//! * ask on behalf of the owner key ([`Author::Owner`]) only for somebody who is at the device or has proven that key. The
//!   word of an admin is not enough: while such a question is open, nobody else changes anything for this customer;
//! * have one writer per customer. If the store says that the number is taken, stop, raise an alert and load again;
//! * tell the visitor only "refused", and write [`Refusal`] to the log. `CopiedKey` is an event of its own.
//!
//! What it does not protect against: many questions from one address push out those of others at that address, and many
//! addresses together those of everybody who is signing in or enrolling. Nobody gets in that way, nobody who is inside is held up, but people may have to try again. The limits per address in front of it still apply.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use heqk_idlog::{decode, encode, record, split, Change, Key, Log, Memory, Op, Proof, Role, Site, Touch, MAX_CHANGE, MAX_RECORD, OWNER};
use heqk_passkey::{verify_registration, verify_sign_in, Expect};
use sha2::{Digest, Sha256};

/// A question is good for two minutes.
pub const ANSWER_SECS: u64 = 120;
/// A change waits ten minutes for the second admin, and as long for the owner key, which is on another machine.
pub const SECOND_SECS: u64 = 600;
/// Open questions of one address, from people who have not signed in.
pub const PER_ADDRESS: usize = 4;
/// Open questions of one person who has.
pub const PER_PERSON: usize = 2;
/// Places that people who are inside cannot take: for the owner key and for signing in.
const FREE: usize = 2;

/// The two clocks of the caller.
#[derive(Clone, Copy, Debug)]
pub struct Time {
    /// Seconds since the start. Never goes back.
    pub up: u64,
    /// Seconds since 1970. `None`: not set or not plausible. Then nobody signs in and nothing changes.
    pub clock: Option<u64>,
}

/// Who asks: the browser's number and its address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Visitor {
    id: [u8; 16],
    address: [u8; 16],
}

impl Visitor {
    pub const fn v4(id: [u8; 16], [a, b, c, d]: [u8; 4]) -> Self {
        Visitor { id, address: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d] }
    }

    /// It counts as its /64: whoever has one address of it has them all. An IPv4 address that is written as an IPv6 one
    /// stays whole, or everybody with IPv4 would be one address.
    pub const fn v6(id: [u8; 16], address: [u8; 16]) -> Self {
        match address {
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, v4 @ ..] => Self::v4(id, v4),
            [a, b, c, d, e, f, g, h, ..] => Visitor { id, address: [a, b, c, d, e, f, g, h, 0, 0, 0, 0, 0, 0, 0, 0] },
        }
    }

    pub const fn id(&self) -> [u8; 16] {
        self.id
    }

    /// What counts as one address. An IPv4 address begins with ten zeros and two times 255.
    pub const fn address(&self) -> [u8; 16] {
        self.address
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Why {
    /// The clock is not set.
    NoClock,
    /// There is no room.
    TooMany,
    /// Nothing was asked, something else was asked, or it was answered already.
    NotAsked,
    /// The answer came too late.
    TooLate,
    /// The question was about another customer.
    Tenant,
    /// No such passkey or person here.
    Unknown,
    /// The passkey's answer is not genuine.
    Answer(heqk_passkey::Refused),
    /// Genuine, but the passkey may have been copied.
    CopiedKey,
    /// The change is not allowed or not proven.
    Change(heqk_idlog::Refused),
    /// Another change of this customer is being written.
    Writing,
    /// The caller's buffer is too small.
    Space,
}

/// Why, and whose passkey it was if that is known. For the log, not for the visitor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refusal {
    pub why: Why,
    pub user: Option<u64>,
}

impl From<Why> for Refusal {
    fn from(why: Why) -> Self {
        Refusal { why, user: None }
    }
}

impl From<heqk_idlog::Refused> for Refusal {
    fn from(r: heqk_idlog::Refused) -> Self {
        match r {
            heqk_idlog::Refused::CopiedKey => Why::CopiedKey.into(),
            r => Why::Change(r).into(),
        }
    }
}

/// Somebody who has signed in. The kernel keeps it; it holds no secret.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Session {
    pub tenant: [u8; 16],
    pub user: u64,
    /// SHA-256 of the id of the passkey that signed in.
    key: [u8; 32],
    began: u64,
    used: u64,
}

/// Why a session is over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ended {
    /// The person was removed or is being recovered, or the customer's chain is not loaded.
    Person,
    /// The passkey that signed in was removed.
    Key,
    /// Signed in too long ago.
    Age,
    /// Not used for too long.
    Idle,
    NoClock,
}

/// (at most, unused at most), in seconds: ADR 0092 D6.
const fn limits(role: Role) -> (u64, u64) {
    match role {
        Role::Admin => (12 * 3600, 15 * 60),
        _ => (24 * 3600, 3600),
    }
}

impl Session {
    /// Somebody who enrols has just touched the new passkey, for this change. That is as good as a sign-in, once the change is
    /// in the chain: until then [`check`](Self::check) says no. `None`: it is another kind of change.
    pub fn enrolled(change: &Change, time: Time) -> Option<Self> {
        let Op::Enrol { key } = change.op else { return None };
        Some(Session { tenant: change.tenant, user: change.author, key: hash(key.id), began: time.up, used: time.up })
    }

    /// Did this passkey sign in?
    pub fn by(&self, id: &[u8]) -> bool {
        hash(id) == self.key
    }

    /// Seconds since the sign-in. A clock that went back: for ever.
    pub fn age(&self, time: Time) -> u64 {
        time.up.checked_sub(self.began).unwrap_or(u64::MAX)
    }

    /// The role this person has now, or why the session is over. It never comes back after it has ended: delete it.
    pub fn check<const U: usize, const K: usize>(&mut self, log: &Log<U, K>, time: Time) -> Result<Role, Ended> {
        let clock = time.clock.ok_or(Ended::NoClock)?;
        if *log.tenant() != self.tenant {
            return Err(Ended::Person);
        }
        let role = log.role(self.user, clock).ok_or(Ended::Person)?;
        if !log.keys(self.user).any(|id| self.by(id)) {
            return Err(Ended::Key);
        }
        // An admin who has to confirm the list first is a viewer, but one who may see everybody.
        let admin = log.users().any(|u| u == (self.user, Role::Admin));
        let (most, unused) = limits(if admin { Role::Admin } else { role });
        if self.age(time) >= most {
            return Err(Ended::Age);
        }
        // A clock that went back gives no difference: over.
        if time.up.checked_sub(self.used).is_none_or(|idle| idle >= unused) {
            return Err(Ended::Idle);
        }
        self.used = time.up;
        Ok(role)
    }
}

/// On whose behalf a change is asked for.
#[derive(Clone, Copy, Debug)]
pub enum Author<'a> {
    /// The customer's owner key will sign it.
    Owner,
    /// Somebody with an invitation, by the number of that invitation. The invitation itself is checked at the end.
    Invited(u64),
    /// Somebody whose session was just checked.
    Person(&'a Session),
}

impl Author<'_> {
    fn number(&self, tenant: &[u8; 16]) -> Result<u64, Refusal> {
        match self {
            Author::Owner => Ok(OWNER),
            Author::Invited(user) => Ok(*user),
            Author::Person(s) if s.tenant == *tenant => Ok(s.user),
            Author::Person(_) => Err(Why::Tenant.into()),
        }
    }
}

// A table of fixed size, and nowhere to put a box: the size of the largest is the price.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy)]
enum Goal {
    SignIn,
    Confirm { user: u64, action: [u8; 32] },
    NewKey { author: u64, enrol: bool },
    Change { raw: [u8; MAX_CHANGE], len: usize, author: u64, enrol: bool },
    Second { user: u64 },
}

impl Goal {
    /// Somebody who has not proven anything yet.
    fn outside(&self) -> bool {
        matches!(self, Goal::SignIn | Goal::NewKey { enrol: true, .. } | Goal::Change { enrol: true, .. })
    }

    /// Who asks, if they have signed in.
    fn person(&self) -> Option<u64> {
        match *self {
            Goal::Confirm { user, .. } | Goal::Second { user } => Some(user),
            Goal::NewKey { author, enrol: false } | Goal::Change { author, enrol: false, .. } if author != OWNER => Some(author),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Question {
    visitor: Visitor,
    tenant: [u8; 16],
    challenge: [u8; 32],
    until: u64,
    goal: Goal,
}

/// A change that is proven and may be written.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Approved {
    /// Which change of the customer it is.
    pub number: u64,
    /// The length of the record in the caller's buffer.
    pub len: usize,
    /// Keep this before the record is written.
    pub memory: Memory,
}

/// What comes after an author's proof.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Write(Approved),
    /// The admin role takes a second admin. The record so far has this length in the caller's buffer, for
    /// [`Waiting::new`]. It is not written.
    Second(usize),
}

/// A change that its author has proven and that waits for a second admin.
#[derive(Clone)]
pub struct Waiting {
    /// The record with the author's touch alone.
    record: [u8; MAX_RECORD],
    len: usize,
    until: u64,
}

impl Waiting {
    /// From the record of [`Step::Second`]. It is checked again, so nobody is asked for a second touch without a genuine
    /// first one.
    pub fn new<const U: usize, const K: usize>(log: &Log<U, K>, record: &[u8], time: Time, site: &Site) -> Option<Self> {
        let mut w = Waiting { record: [0; MAX_RECORD], len: record.len(), until: time.up.saturating_add(SECOND_SECS) };
        w.record.get_mut(..record.len())?.copy_from_slice(record);
        (log.check(record, site) == Err(heqk_idlog::Refused::SecondPerson)).then_some(w)
    }

    /// The change, if it can still be approved.
    pub fn open<const U: usize, const K: usize>(&self, log: &Log<U, K>, time: Time) -> Option<Change<'_>> {
        self.change().filter(|c| time.up < self.until && log.may(c).is_ok())
    }

    /// Until when, in seconds since the start.
    pub fn until(&self) -> u64 {
        self.until
    }

    /// In place of an earlier one of the same author: not for longer than that one. Others wait for the place.
    pub fn not_after(&mut self, until: u64) {
        self.until = self.until.min(until);
    }

    /// Which change it is. The second admin's page gives it back, so that they approve what they were shown.
    pub fn digest(&self) -> Option<[u8; 32]> {
        Some(hash(self.parts()?.0))
    }

    /// What the second admin is asked to approve. Show it.
    pub fn change(&self) -> Option<Change<'_>> {
        decode(self.parts()?.0)
    }

    fn parts(&self) -> Option<(&[u8], Proof<'_>)> {
        split(self.record.get(..self.len)?)
    }
}

/// The open questions, at most `N`.
#[derive(Clone)]
pub struct Desk<const N: usize> {
    open: [Option<Question>; N],
}

impl<const N: usize> Default for Desk<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Desk<N> {
    pub const fn new() -> Self {
        Desk { open: [const { None }; N] }
    }

    /// The challenge for a sign-in. `random`: 32 fresh random bytes.
    pub fn ask_sign_in(&mut self, visitor: Visitor, tenant: [u8; 16], time: Time, random: [u8; 32]) -> Result<[u8; 32], Refusal> {
        self.ask(visitor, tenant, time, random, Goal::SignIn)
    }

    /// Check the answer. The question is used up, whatever comes out.
    pub fn sign_in<const U: usize, const K: usize>(&mut self, log: &mut Log<U, K>, visitor: Visitor, touch: &Touch, time: Time, site: &Site) -> Result<(Session, Role), Refusal> {
        let q = self.answered(visitor, log.tenant(), time)?;
        let Goal::SignIn = q.goal else { return Err(Why::NotAsked.into()) };
        let clock = time.clock.ok_or(Why::NoClock)?;
        let user = touched(log, &q.challenge, touch, site)?;
        let role = log.role(user, clock).ok_or(Refusal { why: Why::Unknown, user: Some(user) })?;
        Ok((Session { tenant: q.tenant, user, key: hash(touch.credential_id), began: time.up, used: time.up }, role))
    }

    /// The challenge for one more touch before a dangerous action. `action`: the SHA-256 of exactly what will be done.
    pub fn ask_confirm(&mut self, visitor: Visitor, session: &Session, action: [u8; 32], time: Time, random: [u8; 32]) -> Result<[u8; 32], Refusal> {
        self.ask(visitor, session.tenant, time, random, Goal::Confirm { user: session.user, action })
    }

    /// The action that was confirmed by the person of this session. The caller does it only if it is the one it is about to
    /// do, and with this session's role: two people at one browser must not lend each other theirs.
    pub fn confirm<const U: usize, const K: usize>(&mut self, log: &mut Log<U, K>, visitor: Visitor, session: &Session, touch: &Touch, time: Time, site: &Site) -> Result<[u8; 32], Refusal> {
        let q = self.answered(visitor, log.tenant(), time)?;
        let Goal::Confirm { user, action } = q.goal else { return Err(Why::NotAsked.into()) };
        let who = touched(log, &q.challenge, touch, site)?;
        if who != user || who != session.user || q.tenant != session.tenant {
            return Err(Refusal { why: Why::Unknown, user: Some(who) });
        }
        Ok(action)
    }

    /// The challenge for making a new passkey: to enrol ([`Author::Invited`]) or as one more ([`Author::Person`]).
    pub fn ask_new_key<const U: usize, const K: usize>(&mut self, log: &Log<U, K>, visitor: Visitor, author: Author, time: Time, random: [u8; 32]) -> Result<[u8; 32], Refusal> {
        let enrol = matches!(author, Author::Invited(_));
        let author = author.number(log.tenant())?;
        if enrol && !log.invited(author, time.clock.ok_or(Why::NoClock)?) {
            return Err(Why::Unknown.into());
        }
        self.ask(visitor, *log.tenant(), time, random, Goal::NewKey { author, enrol })
    }

    /// Check the new passkey. The answer is the next question: the challenge that approves adding it.
    pub fn new_key<const U: usize, const K: usize>(&mut self, log: &Log<U, K>, visitor: Visitor, client_data: &[u8], attestation: &[u8], time: Time, site: &Site) -> Result<[u8; 32], Refusal> {
        let q = self.answered(visitor, log.tenant(), time)?;
        let Goal::NewKey { author, enrol } = q.goal else { return Err(Why::NotAsked.into()) };
        let made = verify_registration(client_data, attestation, &expect(&q.challenge, site)).map_err(Why::Answer)?.credential;
        let key = Key { id: made.id, public_key: made.public_key, device_bound: !made.backup_eligible };
        let op = if enrol { Op::Enrol { key } } else { Op::AddKey { key } };
        self.ask_for(log, author, visitor, op, time)
    }

    /// The challenge that approves this change, and only this one. Refused here: nobody has to touch a key for nothing.
    pub fn ask_change<const U: usize, const K: usize>(&mut self, log: &Log<U, K>, author: Author, visitor: Visitor, op: Op, time: Time) -> Result<[u8; 32], Refusal> {
        let author = author.number(log.tenant())?;
        self.ask_for(log, author, visitor, op, time)
    }

    fn ask_for<const U: usize, const K: usize>(&mut self, log: &Log<U, K>, author: u64, visitor: Visitor, op: Op, time: Time) -> Result<[u8; 32], Refusal> {
        let clock = time.clock.ok_or(Why::NoClock)?;
        let head = log.head();
        let number = head.number.checked_add(1).ok_or(Why::Space)?;
        let change = Change { tenant: *log.tenant(), number, previous: head.digest, time: clock, author, op };
        log.may(&change)?;
        let mut raw = [0; MAX_CHANGE];
        let len = encode(&change, &mut raw).ok_or(Why::Space)?;
        let digest = hash(raw.get(..len).ok_or(Why::Space)?);
        self.ask(visitor, change.tenant, time, digest, Goal::Change { raw, len, author, enrol: matches!(op, Op::Enrol { .. }) })
    }

    /// The change a visitor was asked to approve, for showing it, or for the owner key to sign its bytes.
    pub fn asked(&self, visitor: Visitor) -> Option<(&[u8], Change<'_>)> {
        let q = self.open.iter().flatten().find(|q| q.visitor.id == visitor.id)?;
        let Goal::Change { raw, len, .. } = &q.goal else { return None };
        let raw = raw.get(..*len)?;
        Some((raw, decode(raw)?))
    }

    /// This visitor does not want to go on. Offer it: an open question of the owner key holds up everybody else's changes.
    pub fn withdraw(&mut self, visitor: Visitor) {
        for s in self.open.iter_mut().filter(|s| s.is_some_and(|q| q.visitor.id == visitor.id)) {
            *s = None;
        }
    }

    /// Check the proof of the change and write its record into `out`. From here on no other change of this customer is
    /// approved until this one has been applied. See the caller's duties for the order of the next steps. `waits`: this
    /// customer's change that waits for a second admin, if there is one.
    #[allow(clippy::too_many_arguments)]
    pub fn approve<const U: usize, const K: usize>(&mut self, log: &mut Log<U, K>, visitor: Visitor, proof: &Proof, waits: Option<&Waiting>, time: Time, site: &Site, out: &mut [u8]) -> Result<Step, Refusal> {
        let q = self.answered(visitor, log.tenant(), time)?;
        let Goal::Change { raw, len, author, .. } = q.goal else { return Err(Why::NotAsked.into()) };
        let raw = raw.get(..len).ok_or(Why::Space)?;
        // Somebody who is not an admin can only do this to their own keys.
        let change = decode(raw).ok_or(Why::Space)?;
        let keys = matches!(change.op, Op::AddKey { .. } | Op::RemoveKey { .. });
        if author != OWNER && (self.owner_asks(log, time) || self.waits_for(log, &change, time)) || keys && self.goes_first(log, author, waits, time) {
            return Err(Refusal { why: Why::Writing, user: Some(author) });
        }
        write(log, raw, proof, site, out)
    }

    /// What this customer's people were asked and may still answer.
    fn open<const U: usize, const K: usize>(&self, log: &Log<U, K>, time: Time) -> impl Iterator<Item = &Goal> {
        let tenant = *log.tenant();
        self.open.iter().flatten().filter(move |q| q.tenant == tenant && time.up < q.until).map(|q| &q.goal)
    }

    /// Is the owner key about to sign? Its signature takes minutes, and any change in between makes it void. An admin who is
    /// to be removed would only have to change something all the time.
    fn owner_asks<const U: usize, const K: usize>(&self, log: &Log<U, K>, time: Time) -> bool {
        self.open(log, time).any(|g| matches!(g, Goal::Change { author: OWNER, .. }))
    }

    /// Two more go before everybody else: whoever the owner key has just let in again, and an admin who is about to stop a new
    /// owner key. Otherwise the admin whom that is aimed at would only have to change something all the time.
    fn waits_for<const U: usize, const K: usize>(&self, log: &Log<U, K>, change: &Change, time: Time) -> bool {
        let Some(now) = time.clock else { return false };
        let stops = |g: &Goal| matches!(g, Goal::Change { raw, len, author, .. } if *author != change.author && raw.get(..*len).and_then(decode).is_some_and(|c| c.op == Op::KeepOwner));
        log.let_in(now).is_some_and(|user| user != change.author) || change.op != Op::KeepOwner && log.owner_asked(now).is_some() && self.open(log, time).any(stops)
    }

    /// The same for an admin's change and somebody who is not one.
    fn goes_first<const U: usize, const K: usize>(&self, log: &Log<U, K>, author: u64, waits: Option<&Waiting>, time: Time) -> bool {
        let admin = |user: u64| time.clock.is_some_and(|now| log.role(user, now) == Some(Role::Admin));
        let waits = waits.is_some_and(|w| w.open(log, time).is_some());
        !admin(author)
            && (waits
                || self.open(log, time).any(|g| match g {
                    Goal::Change { author, .. } => admin(*author),
                    Goal::Second { .. } => true,
                    _ => false,
                }))
    }

    /// The challenge for the second admin: the same change that the first one has touched for.
    pub fn ask_second<const U: usize, const K: usize>(&mut self, log: &Log<U, K>, visitor: Visitor, session: &Session, w: &Waiting, time: Time) -> Result<[u8; 32], Refusal> {
        let user = Author::Person(session).number(log.tenant())?;
        let (raw, _) = w.parts().ok_or(Why::Space)?;
        let change = decode(raw).ok_or(Why::Space)?;
        if time.up >= w.until {
            return Err(Why::TooLate.into());
        }
        log.may(&change)?;
        if !log.second(change.author, user, time.clock.ok_or(Why::NoClock)?) {
            return Err(Refusal { why: Why::Change(heqk_idlog::Refused::NotAllowed), user: Some(user) });
        }
        self.ask(visitor, change.tenant, time, hash(raw), Goal::Second { user })
    }

    /// Like [`approve`](Self::approve), with the second admin's touch.
    #[allow(clippy::too_many_arguments)] // the ones of `approve`, and the change that waits
    pub fn approve_second<const U: usize, const K: usize>(&mut self, log: &mut Log<U, K>, visitor: Visitor, w: &Waiting, touch: &Touch, time: Time, site: &Site, out: &mut [u8]) -> Result<Step, Refusal> {
        let q = self.answered(visitor, log.tenant(), time)?;
        let Goal::Second { user } = q.goal else { return Err(Why::NotAsked.into()) };
        let Some((raw, Proof::Touch(first))) = w.parts() else { return Err(Why::Space.into()) };
        if hash(raw) != q.challenge {
            return Err(Why::NotAsked.into()); // another change waits by now
        }
        if time.up >= w.until {
            return Err(Why::TooLate.into());
        }
        if self.owner_asks(log, time) || self.waits_for(log, &decode(raw).ok_or(Why::Space)?, time) {
            return Err(Refusal { why: Why::Writing, user: Some(user) });
        }
        if log.credential(touch.credential_id).is_none_or(|(who, _)| who != user) {
            return Err(Why::Unknown.into());
        }
        write(log, raw, &Proof::Two(first, *touch), site, out)
    }

    fn ask(&mut self, visitor: Visitor, tenant: [u8; 16], time: Time, challenge: [u8; 32], goal: Goal) -> Result<[u8; 32], Refusal> {
        for slot in &mut self.open {
            // one question per browser, and none that is too old
            if slot.is_some_and(|q| q.visitor.id == visitor.id || time.up >= q.until) {
                *slot = None;
            }
        }
        // Whoever has too many gives up the oldest: a stranger one of the same address, a person inside one of their own.
        let (outside, person) = (goal.outside(), goal.person());
        let same = |q: &Question| if outside { q.goal.outside() && q.visitor.address == visitor.address } else { q.tenant == tenant && q.goal.person() == person };
        let most = if outside { PER_ADDRESS } else { PER_PERSON };
        let count = |which: &dyn Fn(&Question) -> bool, open: &[Option<Question>]| open.iter().flatten().filter(|q| which(q)).count();
        if (outside || person.is_some()) && count(&same, &self.open) >= most {
            if let Some(s) = self.oldest(same) {
                *s = None;
            }
        }
        if person.is_some() && count(&|q| q.goal.person().is_some(), &self.open) >= N.saturating_sub(FREE) {
            return Err(Why::TooMany.into());
        }
        // Without a free place the oldest question of a stranger goes. Work of people who are inside is never pushed out.
        let slot = match self.open.iter().position(Option::is_none) {
            Some(i) => self.open.get_mut(i),
            None => self.oldest(|q| q.goal.outside()),
        };
        let secs = if matches!(goal, Goal::Change { author: OWNER, .. }) { SECOND_SECS } else { ANSWER_SECS };
        *slot.ok_or(Why::TooMany)? = Some(Question { visitor, tenant, challenge, until: time.up.saturating_add(secs), goal });
        Ok(challenge)
    }

    fn oldest(&mut self, which: impl Fn(&Question) -> bool) -> Option<&mut Option<Question>> {
        self.open.iter_mut().filter(|s| s.as_ref().is_some_and(&which)).min_by_key(|s| s.as_ref().map(|q| q.until))
    }

    /// What this browser was asked. It is gone afterwards, so a second answer finds nothing.
    fn answered(&mut self, visitor: Visitor, tenant: &[u8; 16], time: Time) -> Result<Question, Refusal> {
        let q = self.open.iter_mut().find(|s| s.is_some_and(|q| q.visitor.id == visitor.id)).and_then(Option::take).ok_or(Why::NotAsked)?;
        if time.up >= q.until {
            return Err(Why::TooLate.into());
        }
        if q.tenant != *tenant {
            return Err(Why::Tenant.into());
        }
        Ok(q)
    }
}

/// Make the record, check it completely, and announce it.
fn write<const U: usize, const K: usize>(log: &mut Log<U, K>, raw: &[u8], proof: &Proof, site: &Site, out: &mut [u8]) -> Result<Step, Refusal> {
    if log.memory().next.is_some() {
        return Err(Why::Writing.into());
    }
    let len = record(raw, proof, out).ok_or(Why::Space)?;
    match log.accept(out.get(..len).ok_or(Why::Space)?, site) {
        Ok(change) => Ok(Step::Write(Approved { number: change.number, len, memory: log.announce(raw) })),
        Err(heqk_idlog::Refused::SecondPerson) => Ok(Step::Second(len)),
        Err(e) => Err(e.into()),
    }
}

fn hash(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// The key must always check the person, and which kind of key a role needs is the chain's matter.
fn expect<'a>(challenge: &'a [u8], site: &'a Site) -> Expect<'a> {
    Expect { challenge, origin: site.origin, rp_id_hash: site.rp_id_hash, user_verification: true, device_bound: false }
}

/// Whose passkey answered this challenge. Its counter is checked and moved on in one step.
fn touched<const U: usize, const K: usize>(log: &mut Log<U, K>, challenge: &[u8; 32], t: &Touch, site: &Site) -> Result<u64, Refusal> {
    let (user, credential) = log.credential(t.credential_id).ok_or(Why::Unknown)?;
    let answer = verify_sign_in(&credential, t.credential_id, t.client_data, t.auth_data, t.signature, &expect(challenge, site)).map_err(|e| Refusal {
        why: match e {
            heqk_passkey::Refused::Counter | heqk_passkey::Refused::CredentialChanged => Why::CopiedKey,
            e => Why::Answer(e),
        },
        user: Some(user),
    })?;
    log.seen(t.credential_id, answer.counter);
    Ok(user)
}
