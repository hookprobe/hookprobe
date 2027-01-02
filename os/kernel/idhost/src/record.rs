// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The record of who did what (ADR 0092 D8, D9): it takes the events of a [`Host`] and keeps them in the identity store.
//!
//! Events are collected into entries. An entry goes out at once when it holds a change or an alert, and otherwise after
//! [`GATHER_SECS`]. What a stranger can cause, which is refusals and the alerts about guessing, always waits for that, so they
//! cannot fill the database. Nobody can push out the others: strangers, each person and what admins do have places of their
//! own, and how many events of each class found none is part of the entry. Entries are numbered, sealed with the customer's
//! key like everything else in the store, only ever added, and deleted by the database itself after a year. They hold the
//! numbers of people, network addresses and times, and never a name, a key or a code.
//!
//! What the caller does, next to what it does for the [`Host`]:
//!
//! 1. On [`Need::Tell`](crate::Need::Tell), and once a second: [`Record::take`]. Tell somebody at once of every event it gives you
//!    for which [`Event::alert`] says so. That does not wait for the store.
//! 2. Ask [`Record::need`] before every [`Host::need`], send what it says, and give the answer to [`Record::replied`].
//! 3. **While [`Record::holds`], do not ask [`Host::need`].** A change is in force as soon as the store has it. The next one waits
//!    until it is on record as well, and until then nobody is told that it is done: ask [`Record::written`], not [`Host::written`].
//! 4. Ask [`Record::flaw`] once a second. Each one is an alert.
//! 5. Go through the record with a [`Check`], and show what it finds missing.
//!
//! Whoever has the database or the connector can delete entries or keep them back, and cannot read, change or invent one. What
//! is missing at the beginning, in the middle or at the end shows to the [`Check`]. A cut end also shows by itself: with the
//! next entry while the device runs, and after a start when a change is in it, because each entry says how many changes there
//! were, and the chain of changes cannot be cut unnoticed.
//!
//! **Not noticed: an end without a change in it that is cut while the device is off,** also when it holds an attack. For that
//! the record needs its second machine, which is not built.
//!
//! With the power, what was not kept yet is lost: up to [`GATHER_SECS`], and everything since the store went away. A change
//! never is, and [`Flaw::Late`] says when the store does not keep entries.
use crate::watch::{Finding, Kind as Attack};
use crate::{Alarm, Event, Host, Job, State, What, Written, JOB_SECS, RETRY_SECS};
use heqk_iam::{Ended, Refusal, Time, Why};
use heqk_idlog::{Refused, Role};
use heqk_idstore::{numbered, Kind, Reply, Request, MAX_ENTRY, SEAL};
use heqk_passkey::Refused as Answer;

/// How long events are collected when nothing urgent is among them.
pub const GATHER_SECS: u64 = 60;
/// An entry that the store has not kept after this is late.
pub const LATE_SECS: u64 = 300;
/// The database deletes entries after a year. A day less, because its clock is another one.
pub const KEPT_SECS: u64 = 364 * 86_400;
/// How many classes of events there are: refusals, what signed-in people do, attacks, changes.
pub const CLASSES: usize = 4;
/// Places in one entry for each class, as in the [`Host`]. Sixteen people may come to work in the same minute.
const PLACES: [usize; CLASSES] = [12, 18, 8, 4];
const EVENTS: usize = 42;
/// Of the first class for people who are known, and at most so many for one of them.
const KNOWN: usize = 4;
const KNOWN_EACH: usize = 2;
/// Of the second for what only admins do, and at most so many of the others for one person. Four sessions may end at once.
const ADMINS: usize = 2;
const EACH: usize = 6;
/// Of the third for what a stranger cannot cause.
const REAL: usize = 4;
const INSIDE: usize = 1;
const VERSION: u8 = 1;
/// Version, flaws, missed events, changes, when, and when the one before.
const HEAD: usize = 1 + 1 + 4 * CLASSES + 8 + 8 + 8;
/// Its time, its kind, and the longest there is: a change.
const LONGEST: usize = 8 + 1 + 3 * 8 + 1 + 1 + 8 + 1;
/// The longest entry before sealing.
pub const MAX_PLAIN: usize = HEAD + EVENTS * LONGEST;
/// "Nobody known", "no time".
const NONE: u64 = u64::MAX;

const _: () = assert!(MAX_PLAIN + SEAL <= MAX_ENTRY);

/// Something is wrong with the record itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flaw {
    /// Entries at the end are gone, or never reached the store: it has fewer than this device has written, or the last one
    /// knows another number of changes than the chain.
    Cut,
    /// The store has an entry that this customer's device did not write, or a second machine writes too.
    Foreign,
    /// The store has not kept an entry for [`LATE_SECS`]. Said once each time.
    Late,
}
const FLAWS: [(u8, Flaw); 3] = [(1, Flaw::Cut), (2, Flaw::Foreign), (4, Flaw::Late)];
const ANY_FLAW: u8 = 7;

type Noted = (Option<u64>, Event);

/// The record of one customer. About 6 KB.
pub struct Record {
    /// Collected, the oldest first, with their time.
    open: [Option<Noted>; EVENTS],
    missed: [u32; CLASSES],
    /// When the first of them came.
    since: Option<u64>,
    /// The number of the next entry. `None`: the store has to say where the record ends.
    next: Option<u64>,
    /// How many changes are on record. `None`: the store has not said it since the start.
    changes: Option<u64>,
    /// When the last entry was made.
    before: Option<u64>,
    /// For the caller, and for the next entry: the sums of [`FLAWS`].
    flaws: u8,
    write_flaws: u8,
    /// The number of the last foreign entry that was told.
    foreign: Option<u64>,
    /// Since when an entry waits for the store, and whether that was told.
    waits: Option<u64>,
    late: bool,
    /// The entry on its way. The same one until the store has it.
    entry: [u8; MAX_PLAIN],
    len: usize,
    /// The change in it.
    holds: bool,
    job: Option<(Job, u64)>,
    jobs: u64,
    retry: u64,
}

impl Default for Record {
    fn default() -> Self {
        Self::new()
    }
}

impl Record {
    pub const fn new() -> Self {
        Record {
            open: [None; EVENTS],
            missed: [0; CLASSES],
            since: None,
            next: None,
            changes: None,
            before: None,
            flaws: 0,
            write_flaws: 0,
            foreign: None,
            waits: None,
            late: false,
            entry: [0; MAX_PLAIN],
            len: 0,
            holds: false,
            job: None,
            jobs: 0,
            retry: 0,
        }
    }

    /// Take every event of the host. `heard` is called with each of them, the oldest first.
    pub fn take<const U: usize, const K: usize, const Q: usize, const S: usize>(&mut self, host: &mut Host<U, K, Q, S>, time: Time, mut heard: impl FnMut(&Event)) {
        while let Some(event) = self.take_one(host, time) {
            heard(&event);
        }
    }

    /// As [`Self::take`], for a caller that can hear of only one event in a call. Call it until there is none.
    pub fn take_one<const U: usize, const K: usize, const Q: usize, const S: usize>(&mut self, host: &mut Host<U, K, Q, S>, time: Time) -> Option<Event> {
        let event = host.event();
        match event {
            Some(event) => self.add(event, time),
            None => {
                for (all, more) in self.missed.iter_mut().zip(host.missed()) {
                    *all = all.saturating_add(more);
                }
            }
        }
        event
    }

    fn add(&mut self, event: Event, time: Time) {
        self.since.get_or_insert(time.up);
        let room = self.fits(&event);
        match self.open.iter_mut().find(|e| e.is_none()).filter(|_| room) {
            Some(place) => *place = Some((time.clock, event)),
            None => {
                if let Some(n) = self.missed.get_mut(event.class()) {
                    *n = n.saturating_add(1);
                }
            }
        }
    }

    /// Is there a place that nobody else has a right to?
    fn fits(&self, event: &Event) -> bool {
        let class = event.class();
        let of = |user: u64| self.open.iter().flatten().filter(|(_, e)| e.class() == class && e.person() == Some(user)).count();
        // left for others, and at most for this person
        let (spare, most) = match event {
            Event::Refused(Refusal { user: None, .. }) => (KNOWN, None),
            Event::Refused(_) => (0, Some(KNOWN_EACH)),
            Event::Attack(f) if stranger(f) => (REAL, None),
            // One place is always left for a change. There is only one at a time.
            Event::Stopped(_) | Event::Resumed(_) => (1, None),
            Event::Attack(_) | Event::Changed { .. } => (0, None),
            e if e.of_admin() => (0, None),
            _ => (ADMINS, Some(EACH)),
        };
        self.room(class) > spare && event.person().zip(most).is_none_or(|(user, most)| of(user) < most)
    }

    fn room(&self, class: usize) -> usize {
        let used = self.open.iter().flatten().filter(|(_, e)| e.class() == class).count();
        PLACES.get(class).map_or(0, |most| most.saturating_sub(used))
    }

    /// The number of the change that was taken and is not in an entry yet.
    fn change(&self) -> Option<u64> {
        self.open.iter().flatten().find_map(|(_, e)| if let Event::Changed { number, .. } = e { Some(*number) } else { None })
    }

    /// A change waits to be put on record. Do not ask [`Host::need`] before it is.
    pub fn holds(&self) -> bool {
        self.holds || self.change().is_some()
    }

    /// How many changes are on record. Where the chain has fewer, the store's chain is an old copy: show it to the owner before they
    /// sign [`Host::the_end`].
    pub fn changes(&self) -> Option<u64> {
        self.changes
    }

    /// What became of a change, as [`Host::written`], but only done when it is on record too.
    pub fn written<const U: usize, const K: usize, const Q: usize, const S: usize>(&self, host: &Host<U, K, Q, S>, digest: &[u8; 32]) -> Written {
        let untaken = host.events.iter().flatten().any(|e| matches!(e, Event::Changed { .. }));
        match host.written(digest) {
            Written::Yes if self.holds() || untaken => Written::WillBe,
            other => other,
        }
    }

    /// The number of the last entry that the store said it has kept. `None`: there is none, or the store has not said it yet.
    pub fn last(&self) -> Option<u64> {
        self.next.and_then(|n| n.checked_sub(1)).filter(|n| *n > 0)
    }

    /// Something wrong with the record itself. Ask until there is nothing more. The next entry says it as well.
    pub fn flaw<const U: usize, const K: usize, const Q: usize, const S: usize>(&mut self, host: &Host<U, K, Q, S>, time: Time) -> Option<Flaw> {
        let quiet = self.next.is_some() && host.state == State::Ready && !self.holds();
        if quiet && self.changes.is_some_and(|n| n != host.changes()) {
            self.changes = Some(host.changes());
            self.found(Flaw::Cut);
        }
        if self.len > 0 || self.holds() || self.since.is_some_and(|s| time.up.saturating_sub(s) >= GATHER_SECS) {
            let since = *self.waits.get_or_insert(time.up);
            if !self.late && time.up.saturating_sub(since) >= LATE_SECS {
                self.late = true;
                self.found(Flaw::Late);
            }
        }
        let (bit, flaw) = FLAWS.into_iter().find(|(bit, _)| self.flaws & bit != 0)?;
        self.flaws &= !bit;
        Some(flaw)
    }

    fn found(&mut self, flaw: Flaw) {
        let bit = FLAWS.into_iter().find(|(_, f)| *f == flaw).map_or(0, |(bit, _)| bit);
        self.flaws |= bit;
        self.write_flaws |= bit;
    }

    /// The request to send to the store now, if there is one, for [`Self::replied`].
    pub fn need<const U: usize, const K: usize, const Q: usize, const S: usize>(&mut self, host: &Host<U, K, Q, S>, time: Time, out: &mut [u8]) -> Option<(Job, usize)> {
        if self.job.is_some_and(|(_, until)| time.up < until) || time.up < self.retry {
            return None;
        }
        let (key, tenant) = (host.key.as_ref()?, host.tenant);
        let n = match self.next {
            None => Request::LastLogged { tenant }.encode(out)?,
            Some(number) => {
                if self.len == 0 {
                    self.close(time)?;
                }
                let mut sealed = [0; MAX_ENTRY];
                let n = key.seal(Kind::Entry, &tenant, number, self.entry.get(..self.len)?, &mut sealed)?;
                Request::Log { tenant, number, entry: sealed.get(..n)? }.encode(out)?
            }
        };
        self.jobs = self.jobs.wrapping_add(1);
        let job = Job(self.jobs);
        self.job = Some((job, time.up.saturating_add(JOB_SECS)));
        Some((job, n))
    }

    /// Make an entry of what was collected, if it is time.
    fn close(&mut self, time: Time) -> Option<()> {
        let now = |e: &Event| match e {
            Event::Changed { .. } => true,
            Event::Attack(f) if stranger(f) => false,
            e => e.alert(),
        };
        let urgent = self.write_flaws != 0 || self.open.iter().flatten().any(|(_, e)| now(e));
        // The places for attacks cannot fill up in silence: half of them are for those that are urgent.
        let full = self.room(INSIDE) <= ADMINS;
        if !(urgent || full || time.up.saturating_sub(self.since?) >= GATHER_SECS) {
            return None;
        }
        let (before, change) = (self.changes?, self.change());
        // Changes come one by one, or the last one once more after a power cut.
        if change.is_some_and(|n| n != before && Some(n) != before.checked_add(1)) {
            self.found(Flaw::Cut);
        }
        let changes = change.unwrap_or(before);
        let mut w = Writer { buf: &mut self.entry, len: 0 };
        w.bytes(&[VERSION, self.write_flaws])?;
        for n in self.missed {
            w.bytes(&n.to_be_bytes())?;
        }
        for n in [changes, time.clock.unwrap_or(NONE), self.before.unwrap_or(NONE)] {
            w.number(n)?;
        }
        for (at, e) in self.open.iter().flatten() {
            w.number(at.unwrap_or(NONE))?;
            w.event(e)?;
        }
        (self.len, self.holds, self.changes) = (w.len, change.is_some(), Some(changes));
        (self.open, self.missed, self.since, self.write_flaws) = ([None; EVENTS], [0; CLASSES], None, 0);
        self.before = time.clock;
        Some(())
    }

    /// The store's answer. `None`: there was none, or the connection broke.
    pub fn replied<const U: usize, const K: usize, const Q: usize, const S: usize>(&mut self, host: &Host<U, K, Q, S>, job: Job, reply: Option<&[u8]>, time: Time) {
        if self.job.take_if(|(open, _)| *open == job).is_none() {
            return;
        }
        match (self.next, reply.and_then(Reply::decode)) {
            (None, Some(Reply::Page(mut page))) => {
                self.end(host, page.next());
                // no number is left: ask again, but not all the time
                self.retry = if self.next.is_none() { time.up.saturating_add(RETRY_SECS) } else { 0 };
            }
            (Some(number), Some(Reply::Kept)) => {
                self.next = number.checked_add(1);
                (self.len, self.holds, self.waits, self.late) = (0, false, None, false);
            }
            // The entry stays, and goes behind whatever is there now.
            (Some(_), Some(Reply::Taken)) => self.look_again(Flaw::Foreign, time),
            (Some(_), Some(Reply::Gap)) => self.look_again(Flaw::Cut, time),
            _ => self.retry = time.up.saturating_add(RETRY_SECS),
        }
    }

    fn look_again(&mut self, flaw: Flaw, time: Time) {
        (self.next, self.retry) = (None, time.up.saturating_add(RETRY_SECS));
        self.found(flaw);
    }

    /// The last entry that the store has.
    fn end<const U: usize, const K: usize, const Q: usize, const S: usize>(&mut self, host: &Host<U, K, Q, S>, last: Option<&[u8]>) {
        let mut plain = [0; MAX_PLAIN];
        let number = last.and_then(numbered).map_or(0, |(n, _)| n);
        let there = match last {
            None => Some(0),
            Some(item) => host.recorded(item, &mut plain).map(|e| {
                self.before = self.before.or(e.at);
                e.changes
            }),
        };
        self.next = number.checked_add(1);
        if there.is_none() && self.foreign != Some(number) {
            self.foreign = Some(number);
            self.found(Flaw::Foreign);
        }
        self.changes = self.changes.or(there).or(Some(0));
    }
}

/// Can somebody without any passkey cause this?
fn stranger(f: &Finding) -> bool {
    matches!(f.kind, Attack::Guessing | Attack::Spread)
}

/// Goes along when the record is read, and says what is missing. Read on until [`Check::ended`]. When a page is empty before that,
/// the end is missing.
pub struct Check {
    want: u64,
    first: bool,
}
impl Check {
    /// `from`: the number that is asked for first. 0 is the beginning.
    pub const fn new(from: u64) -> Self {
        Check { want: if from == 0 { 1 } else { from }, first: true }
    }

    /// The next entry that the store gave. `false`: there is one missing before it. Not when it is the first one and the ones
    /// before it are old enough to be deleted: every entry says when the one before it was made.
    pub fn follows(&mut self, entry: &Entry, now: Option<u64>) -> bool {
        let old = || entry.before.zip(now).is_some_and(|(before, now)| now.saturating_sub(before) >= KEPT_SECS);
        let good = entry.number == self.want || self.first && entry.number > self.want && old();
        (self.want, self.first) = (entry.number.saturating_add(1), false);
        good
    }

    /// Was the last entry there that the store said it has kept?
    pub fn ended(&self, record: &Record) -> bool {
        record.next.is_some_and(|next| self.want >= next)
    }
}

/// An entry as it is read back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry<'b> {
    /// They follow each other without a gap: see [`Check`].
    pub number: u64,
    flaws: u8,
    /// Events that found no room, for each class: refusals, what signed-in people did, attacks, changes.
    pub missed: [u32; CLASSES],
    /// How many changes the chain had.
    pub changes: u64,
    /// When it was made, and the one before it. `None`: the clock was not set, or there was none before.
    pub at: Option<u64>,
    pub before: Option<u64>,
    events: &'b [u8],
}

impl<'b> Entry<'b> {
    pub(crate) fn read(number: u64, plain: &'b [u8]) -> Option<Self> {
        let mut r = Reader(plain);
        if r.byte()? != VERSION {
            return None;
        }
        let flaws = r.byte().filter(|f| *f <= ANY_FLAW)?;
        let mut missed = [0; CLASSES];
        for n in &mut missed {
            *n = u32::from_be_bytes(r.take()?);
        }
        let entry = Entry { number, flaws, missed, changes: r.number()?, at: r.maybe()?, before: r.maybe()?, events: r.0 };
        // all of it is looked at here, so that going through the events cannot end early
        while !r.0.is_empty() {
            r.noted()?;
        }
        Some(entry)
    }

    /// Found wrong with the record before this entry.
    pub fn flaws(&self) -> impl Iterator<Item = Flaw> {
        let flaws = self.flaws;
        FLAWS.into_iter().filter(move |(bit, _)| flaws & bit != 0).map(|(_, flaw)| flaw)
    }

    /// The events with their time, the oldest first. No time: the clock was not set.
    pub fn events(&self) -> impl Iterator<Item = (Option<u64>, Event)> + 'b {
        let mut r = Reader(self.events);
        core::iter::from_fn(move || r.noted())
    }
}

// ------------------------------------------------------------ the bytes

/// Each kind has a number that never changes, and the compiler asks for one when a kind is added.
macro_rules! codes {
    ($($to:ident, $from:ident, $t:ty: $($n:literal $v:path,)*;)*) => { $(
        fn $to(v: $t) -> u8 {
            match v { $($v => $n,)* }
        }
        fn $from(n: u8) -> Option<$t> {
            match n { $($n => Some($v),)* _ => None }
        }
    )* };
}
codes! {
    of_role, to_role, Role: 1 Role::Viewer, 2 Role::Analyst, 3 Role::Responder, 4 Role::Admin,;
    of_ended, to_ended, Ended: 1 Ended::Person, 2 Ended::Key, 3 Ended::Age, 4 Ended::Idle, 5 Ended::NoClock,;
    of_attack, to_attack, Attack: 1 Attack::Guessing, 2 Attack::Spread, 3 Attack::AfterRefusals, 4 Attack::CopiedKey, 5 Attack::SessionElsewhere,
        6 Attack::KeyAfterRefusals, 7 Attack::KeyFromNewPlace, 8 Attack::Probing,;
    of_answer, to_answer, Answer: 1 Answer::Caller, 2 Answer::TooLong, 3 Answer::ClientData, 4 Answer::WrongType, 5 Answer::Challenge, 6 Answer::Origin,
        7 Answer::CrossOrigin, 8 Answer::AuthData, 9 Answer::RelyingParty, 10 Answer::NotPresent, 11 Answer::NotVerified, 12 Answer::NotDeviceBound,
        13 Answer::Attestation, 14 Answer::Key, 15 Answer::CredentialId, 16 Answer::CredentialChanged, 17 Answer::Signature, 18 Answer::Counter,;
    of_refused, to_refused, Refused: 1 Refused::Malformed, 2 Refused::Tenant, 3 Refused::Order, 4 Refused::OtherChain, 5 Refused::Unannounced, 6 Refused::Time,
        7 Refused::Ahead, 8 Refused::Unknown, 9 Refused::NotAllowed, 10 Refused::LastAdmin, 11 Refused::LastKey, 12 Refused::NeedsHardwareKey,
        13 Refused::NotEnrolled, 14 Refused::TooOften, 15 Refused::Until, 16 Refused::Expired, 17 Refused::Duplicate, 18 Refused::Full,
        19 Refused::SecondPerson, 20 Refused::OwnerKey, 21 Refused::Proof, 22 Refused::CopiedKey,;
}

/// Two bytes: which, and more about it.
fn of_why(w: Why) -> [u8; 2] {
    match w {
        Why::NoClock => [1, 0],
        Why::TooMany => [2, 0],
        Why::NotAsked => [3, 0],
        Why::TooLate => [4, 0],
        Why::Tenant => [5, 0],
        Why::Unknown => [6, 0],
        Why::Answer(a) => [7, of_answer(a)],
        Why::CopiedKey => [8, 0],
        Why::Change(r) => [9, of_refused(r)],
        Why::Writing => [10, 0],
        Why::Space => [11, 0],
    }
}
fn to_why(b: [u8; 2]) -> Option<Why> {
    Some(match b {
        [1, 0] => Why::NoClock,
        [2, 0] => Why::TooMany,
        [3, 0] => Why::NotAsked,
        [4, 0] => Why::TooLate,
        [5, 0] => Why::Tenant,
        [6, 0] => Why::Unknown,
        [7, a] => Why::Answer(to_answer(a)?),
        [8, 0] => Why::CopiedKey,
        [9, r] => Why::Change(to_refused(r)?),
        [10, 0] => Why::Writing,
        [11, 0] => Why::Space,
        _ => return None,
    })
}

/// Which, the role, until when.
fn of_what(w: What) -> (u8, u8, u64) {
    match w {
        What::Invited => (1, 0, 0),
        What::Enrolled => (2, 0, 0),
        What::KeyAdded => (3, 0, 0),
        What::KeyRemoved => (4, 0, 0),
        What::Role(r) => (5, of_role(r), 0),
        What::Lent(r, until) => (6, of_role(r), until),
        What::Recovered => (7, 0, 0),
        What::Removed => (8, 0, 0),
        What::Reviewed => (9, 0, 0),
        What::HardwareOnly => (10, 0, 0),
        What::NewOwner => (11, 0, 0),
        What::OwnerAsked => (12, 0, 0),
        What::OwnerKept => (13, 0, 0),
    }
}
fn to_what(w: (u8, u8, u64)) -> Option<What> {
    Some(match w {
        (1, 0, 0) => What::Invited,
        (2, 0, 0) => What::Enrolled,
        (3, 0, 0) => What::KeyAdded,
        (4, 0, 0) => What::KeyRemoved,
        (5, r, 0) => What::Role(to_role(r)?),
        (6, r, until) => What::Lent(to_role(r)?, until),
        (7, 0, 0) => What::Recovered,
        (8, 0, 0) => What::Removed,
        (9, 0, 0) => What::Reviewed,
        (10, 0, 0) => What::HardwareOnly,
        (11, 0, 0) => What::NewOwner,
        (12, 0, 0) => What::OwnerAsked,
        (13, 0, 0) => What::OwnerKept,
        _ => return None,
    })
}

fn of_alarm(a: Alarm) -> (u8, u64) {
    match a {
        Alarm::RolledBack => (1, 0),
        Alarm::Foreign(n) => (2, n),
        Alarm::OldNote(n) => (3, n),
        Alarm::NoNote => (4, 0),
        Alarm::NotTaken => (5, 0),
        Alarm::Own => (6, 0),
    }
}
fn to_alarm(a: (u8, u64)) -> Option<Alarm> {
    Some(match a {
        (1, 0) => Alarm::RolledBack,
        (2, n) => Alarm::Foreign(n),
        (3, n) => Alarm::OldNote(n),
        (4, 0) => Alarm::NoNote,
        (5, 0) => Alarm::NotTaken,
        (6, 0) => Alarm::Own,
        _ => return None,
    })
}

struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
}
impl Writer<'_> {
    fn bytes(&mut self, b: &[u8]) -> Option<()> {
        let end = self.len.checked_add(b.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(b);
        self.len = end;
        Some(())
    }
    fn number(&mut self, n: u64) -> Option<()> {
        self.bytes(&n.to_be_bytes())
    }
    fn event(&mut self, e: &Event) -> Option<()> {
        match *e {
            Event::SignedIn(user) => self.bytes(&[1]).and_then(|()| self.number(user)),
            Event::SignedOut(user) => self.bytes(&[2]).and_then(|()| self.number(user)),
            Event::SessionEnded(user, why) => {
                self.bytes(&[3, of_ended(why)])?;
                self.number(user)
            }
            Event::Refused(r) => {
                let [why, more] = of_why(r.why);
                self.bytes(&[4, why, more])?;
                self.number(r.user.unwrap_or(NONE))
            }
            Event::Proposed { by } => self.bytes(&[5]).and_then(|()| self.number(by)),
            Event::Changed { number, by, whom, what, admin_less } => {
                let (what, role, until) = of_what(what);
                self.bytes(&[6, what, role, u8::from(admin_less)])?;
                [number, by, whom, until].into_iter().try_for_each(|n| self.number(n))
            }
            Event::Reloading => self.bytes(&[7]),
            Event::Stopped(alarm) => {
                let (alarm, n) = of_alarm(alarm);
                self.bytes(&[8, alarm])?;
                self.number(n)
            }
            Event::Resumed(n) => self.bytes(&[9]).and_then(|()| self.number(n)),
            Event::Attack(f) => {
                self.bytes(&[10, of_attack(f.kind)])?;
                self.number(f.user.unwrap_or(NONE))?;
                self.bytes(&f.address)?;
                self.bytes(&u32::try_from(f.count).unwrap_or(u32::MAX).to_be_bytes())
            }
            Event::Named(user) => self.bytes(&[11]).and_then(|()| self.number(user)),
            Event::NameDropped { by, whom } => {
                self.bytes(&[12])?;
                self.number(by)?;
                self.number(whom)
            }
        }
    }
}

struct Reader<'b>(&'b [u8]);
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (b, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*b)
    }
    fn byte(&mut self) -> Option<u8> {
        self.take::<1>().map(|[b]| b)
    }
    fn number(&mut self) -> Option<u64> {
        self.take().map(u64::from_be_bytes)
    }
    fn maybe(&mut self) -> Option<Option<u64>> {
        self.number().map(|n| Some(n).filter(|n| *n != NONE))
    }
    fn noted(&mut self) -> Option<Noted> {
        let at = self.maybe()?;
        let event = match self.byte()? {
            1 => Event::SignedIn(self.number()?),
            2 => Event::SignedOut(self.number()?),
            3 => {
                let why = to_ended(self.byte()?)?;
                Event::SessionEnded(self.number()?, why)
            }
            4 => {
                let why = to_why(self.take()?)?;
                Event::Refused(Refusal { why, user: self.maybe()? })
            }
            5 => Event::Proposed { by: self.number()? },
            6 => {
                let [what, role, less] = self.take()?;
                let (number, by, whom, until) = (self.number()?, self.number()?, self.number()?, self.number()?);
                Event::Changed { number, by, whom, what: to_what((what, role, until))?, admin_less: [false, true].get(usize::from(less)).copied()? }
            }
            7 => Event::Reloading,
            8 => {
                let alarm = self.byte()?;
                Event::Stopped(to_alarm((alarm, self.number()?))?)
            }
            9 => Event::Resumed(self.number()?),
            10 => {
                let kind = to_attack(self.byte()?)?;
                Event::Attack(Finding { kind, user: self.maybe()?, address: self.take()?, count: usize::try_from(u32::from_be_bytes(self.take()?)).ok()? })
            }
            11 => Event::Named(self.number()?),
            12 => Event::NameDropped { by: self.number()?, whom: self.number()? },
            _ => return None,
        };
        Some((at, event))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::panic)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// One of each, with every reason, role and alarm there is.
    fn all() -> Vec<Event> {
        let n = || 0..=u8::MAX;
        let mut v: Vec<Event> = [Event::SignedIn(1), Event::SignedOut(2), Event::Proposed { by: 3 }, Event::Reloading, Event::Resumed(NONE), Event::Named(4), Event::NameDropped { by: 5, whom: 6 }].into();
        v.extend(n().filter_map(to_ended).map(|why| Event::SessionEnded(4, why)));
        for (a, b) in n().flat_map(|a| n().map(move |b| (a, b))) {
            v.extend(to_why([a, b]).map(|why| Event::Refused(Refusal { why, user: (b % 2 == 0).then_some(u64::from(b)) })));
            for until in [0, 7] {
                v.extend(to_what((a, b, until)).map(|what| Event::Changed { number: 5, by: 0, whom: 6, what, admin_less: until > 0 }));
            }
        }
        v.extend(n().flat_map(|a| [to_alarm((a, 0)), to_alarm((a, 8))]).flatten().map(Event::Stopped));
        v.extend(n().filter_map(to_attack).map(|kind| Event::Attack(Finding { kind, user: Some(9), address: [7; 16], count: 70_000 })));
        v
    }

    fn write(events: &[Event]) -> Vec<u8> {
        let mut buf = [0; MAX_PLAIN];
        let mut w = Writer { buf: &mut buf, len: 0 };
        w.bytes(&[VERSION, 5, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 6]).unwrap();
        [12, 13, NONE].into_iter().for_each(|n| w.number(n).unwrap());
        for (i, e) in events.iter().enumerate() {
            w.number(if i % 2 == 0 { NONE } else { i as u64 }).unwrap();
            w.event(e).unwrap();
        }
        let n = w.len;
        buf[..n].to_vec()
    }

    #[test]
    fn every_event_and_back() {
        let all = all();
        assert_eq!(all.len(), 7 + 5 + (9 + 18 + 22) + (11 + 4 + 2 * 4) + (6 + 2) + 8);
        for (i, e) in all.iter().enumerate() {
            assert!(!all[..i].contains(e), "{e:?} twice");
            let b = write(&[*e, *e]);
            let entry = Entry::read(4, &b).unwrap();
            assert_eq!((entry.number, entry.missed, entry.changes, entry.at, entry.before), (4, [3, 4, 5, 6], 12, Some(13), None));
            assert_eq!(entry.flaws().collect::<Vec<_>>(), [Flaw::Cut, Flaw::Late]);
            assert_eq!(entry.events().collect::<Vec<_>>(), [(None, *e), (Some(1), *e)]);
            assert!(b.len() <= HEAD + 2 * LONGEST);
            let one = HEAD + (b.len() - HEAD) / 2;
            for cut in 0..b.len() {
                assert_eq!(Entry::read(4, &b[..cut]).is_some(), cut == HEAD || cut == one, "{e:?} {cut}");
            }
        }
    }

    /// Whatever is changed: no panic, and what can be read is written back byte for byte.
    #[test]
    fn anything() {
        let (all, mut read) = (all(), 0);
        for e in &all {
            let b = write(&[*e]);
            for i in HEAD..b.len() {
                for x in 1..=u8::MAX {
                    let mut c = b.clone();
                    c[i] ^= x;
                    let Some(entry) = Entry::read(1, &c) else { continue };
                    read += 1;
                    let mut buf = [0; MAX_PLAIN];
                    let mut w = Writer { buf: &mut buf, len: 0 };
                    for (at, e) in entry.events() {
                        w.number(at.unwrap_or(NONE)).unwrap();
                        w.event(&e).unwrap();
                    }
                    let n = w.len;
                    assert_eq!(buf[..n], c[HEAD..], "{e:?}");
                }
            }
        }
        assert!(read > 100_000, "{read}");
        let head = |version, flaws| Entry::read(1, &[&[version, flaws][..], &[0; HEAD - 2]].concat()).is_some();
        assert_eq!([head(1, 0), head(1, ANY_FLAW), head(1, ANY_FLAW + 1), head(1, 128), head(0, 0), head(2, 0)], [true, true, false, false, false, false]);
        assert_eq!(Entry::read(1, &[]), None);
    }

    /// The most that can come together still fits.
    #[test]
    fn the_fullest_entry() {
        let mut r = Record::new();
        let longest = Event::Changed { number: 1, by: 1, whom: 1, what: What::Lent(Role::Admin, 1), admin_less: true };
        r.open = [Some((Some(1), longest)); EVENTS];
        r.changes = Some(0);
        assert_eq!(r.close(Time { up: 0, clock: None }), Some(()));
        assert_eq!((r.len, PLACES.iter().sum::<usize>()), (MAX_PLAIN, EVENTS));
        assert!(core::mem::size_of::<Record>() < 6000, "{}", core::mem::size_of::<Record>());
    }

    type H = Host<2, 2, 2, 8>;
    const CHANGED: Event = Event::Changed { number: 1, by: 1, whom: 3, what: What::Removed, admin_less: false };

    /// A started customer with no change yet, and a record whose end is known.
    fn ready() -> (H, Record) {
        let mut h = H::empty();
        (h.state, h.key) = (State::Ready, Some(heqk_idstore::CustomerKey::new(&[7; 32])));
        let mut r = Record::new();
        (r.next, r.changes) = (Some(1), Some(0));
        (h, r)
    }
    fn at(up: u64) -> Time {
        Time { up, clock: Some(1_800_000_000 + up) }
    }
    fn add(r: &mut Record, events: impl IntoIterator<Item = Event>) -> usize {
        let before = r.open.iter().flatten().count();
        events.into_iter().for_each(|e| r.add(e, at(0)));
        r.open.iter().flatten().count() - before
    }

    #[test]
    fn what_the_host_had_no_place_for_is_counted_too() {
        let (mut h, mut r) = ready();
        for _ in 0..2 {
            h.missed = [1, 2, 3, u32::MAX - 1];
            r.take(&mut h, at(0), |_| panic!());
        }
        assert_eq!((r.missed, h.missed), ([2, 4, 6, u32::MAX], [0; CLASSES]));
    }

    #[test]
    fn everybody_has_places_of_their_own() {
        // stops and starts leave a place for a change
        let (_, mut r) = ready();
        assert_eq!((add(&mut r, [Event::Stopped(Alarm::Own); 9]), r.missed), (3, [0, 0, 0, 6]));
        assert_eq!(add(&mut r, [CHANGED]), 1);
        // many people leave places for what admins do
        let (_, mut r) = ready();
        assert_eq!(add(&mut r, (1..=30).map(Event::SignedIn)), PLACES[INSIDE] - ADMINS);
        assert_eq!(add(&mut r, [Event::Proposed { by: 1 }; 3]), ADMINS);
        // and what somebody did as an admin does not use up their own places
        let (_, mut r) = ready();
        assert_eq!(add(&mut r, [Event::Proposed { by: 1 }; EACH]), EACH);
        assert_eq!(add(&mut r, [Event::SignedIn(1); EACH + 1]), EACH);
    }

    #[test]
    fn a_full_entry_does_not_wait() {
        let (_, mut r) = ready();
        add(&mut r, (1..16).map(Event::SignedIn));
        assert_eq!(r.close(at(GATHER_SECS - 1)), None);
        add(&mut r, [Event::SignedIn(16)]);
        assert_eq!(r.close(at(0)), Some(()));
        // attacks that anybody can cause wait, however many: they never fill their places
        let (_, mut r) = ready();
        assert_eq!(add(&mut r, [Event::Attack(Finding { kind: Attack::Guessing, user: None, address: [7; 16], count: 9 }); 20]), 4);
        assert_eq!((r.close(at(GATHER_SECS - 1)), r.close(at(GATHER_SECS))), (None, Some(())));
    }

    #[test]
    fn a_change_is_done_when_it_is_on_record() {
        let (mut h, mut r) = ready();
        h.last = Some([5; 32]);
        assert_eq!((r.written(&h, &[5; 32]), r.holds()), (Written::Yes, false));
        // not taken yet
        h.events[0] = Some(CHANGED);
        assert_eq!((r.written(&h, &[5; 32]), r.holds()), (Written::WillBe, false));
        // taken, but in no entry
        r.take(&mut h, at(0), |_| {});
        assert_eq!((r.written(&h, &[5; 32]), r.holds()), (Written::WillBe, true));
        // in an entry that the store does not have
        r.close(at(0)).unwrap();
        assert_eq!((r.written(&h, &[5; 32]), r.holds()), (Written::WillBe, true));
        let (job, _) = r.need(&h, at(0), &mut [0; heqk_idstore::MAX_REQUEST]).unwrap();
        r.replied(&h, job, Some(&kept()), at(0));
        assert_eq!((r.written(&h, &[5; 32]), r.holds(), r.last()), (Written::Yes, false, Some(1)));
    }

    fn kept() -> Vec<u8> {
        let mut b = [0; 64];
        let n = Reply::Kept.encode(&mut b).unwrap();
        b[..n].to_vec()
    }

    /// The chain and the record count changes. While one of them is on its way they differ, and nothing is wrong.
    #[test]
    fn a_change_on_its_way_is_no_cut() {
        let (h, mut r) = ready();
        r.changes = Some(1);
        r.holds = true;
        assert_eq!(r.flaw(&h, at(0)), None);
        r.holds = false;
        assert_eq!((r.flaw(&h, at(0)), r.flaw(&h, at(0)), r.changes), (Some(Flaw::Cut), None, Some(0)));
    }

    /// From when on an entry is late: at once for a change, after the time of collecting for the rest.
    #[test]
    fn late() {
        let first_late = |r: &mut Record, h: &H| (0..1000).find(|up| r.flaw(h, at(*up)) == Some(Flaw::Late));
        // nothing to keep
        let (h, mut r) = ready();
        assert_eq!(first_late(&mut r, &h), None);
        // a change that no entry takes, because the store does not say where the record ends
        add(&mut r, [CHANGED]);
        r.next = None;
        assert_eq!(first_late(&mut r, &h), Some(LATE_SECS));
        // the same with anything else
        let (h, mut r) = ready();
        add(&mut r, [Event::SignedIn(1)]);
        r.next = None;
        assert_eq!(first_late(&mut r, &h), Some(GATHER_SECS + LATE_SECS));
        assert_eq!(first_late(&mut r, &h), None); // said once
        // an entry without a change that the store does not take
        let (h, mut r) = ready();
        add(&mut r, [Event::SignedIn(1)]);
        r.close(at(GATHER_SECS)).unwrap();
        assert_eq!((r.since, first_late(&mut r, &h)), (None, Some(LATE_SECS)));
    }

    /// Each entry has the whole time again, also when the next one was waiting behind it, and may be late again.
    #[test]
    fn late_starts_anew_with_each_entry() {
        let (h, mut r) = ready();
        let mut out = [0; heqk_idstore::MAX_REQUEST];
        add(&mut r, [Event::SignedIn(1)]);
        let (job, _) = r.need(&h, at(GATHER_SECS), &mut out).unwrap();
        assert_eq!(r.flaw(&h, at(GATHER_SECS)), None);
        add(&mut r, [Event::SignedIn(2)]);
        let until = GATHER_SECS + LATE_SECS;
        r.replied(&h, job, Some(&kept()), at(until - 1));
        assert_eq!((r.flaw(&h, at(until - 1)), r.flaw(&h, at(until))), (None, None));
        assert_eq!(r.flaw(&h, at(until - 1 + LATE_SECS)), Some(Flaw::Late));
        let (job, _) = r.need(&h, at(until - 1 + LATE_SECS), &mut out).unwrap();
        r.replied(&h, job, Some(&kept()), at(until + LATE_SECS));
        assert_eq!((r.waits, r.late), (None, false));
    }

    /// One request at a time, and only the answer to that one counts.
    #[test]
    fn an_old_answer_is_not_the_answer() {
        let (h, mut r) = ready();
        let mut out = [0; heqk_idstore::MAX_REQUEST];
        add(&mut r, [CHANGED]);
        let (old, _) = r.need(&h, at(0), &mut out).unwrap();
        assert_eq!((r.need(&h, at(0), &mut out), r.need(&h, at(JOB_SECS - 1), &mut out)), (None, None));
        let (new, _) = r.need(&h, at(JOB_SECS), &mut out).unwrap();
        assert_ne!(old, new);
        r.replied(&h, old, Some(&kept()), at(JOB_SECS));
        assert_eq!((r.holds(), r.last(), r.need(&h, at(JOB_SECS), &mut out)), (true, None, None));
        r.replied(&h, new, Some(&kept()), at(JOB_SECS));
        assert_eq!((r.holds(), r.last()), (false, Some(1)));
    }

    /// A store that refuses is not asked without a pause, and the next entry names the time of the one that was made before it,
    /// not of the last one that the store still has.
    #[test]
    fn after_a_refusal() {
        for (refusal, flaw) in [(Reply::Gap, Flaw::Cut), (Reply::Taken, Flaw::Foreign)] {
            let (h, mut r) = ready();
            let (mut out, mut b) = ([0; heqk_idstore::MAX_REQUEST], [0; heqk_idstore::MAX_REPLY]);
            // the store's last entry, made long ago
            r.before = None;
            add(&mut r, [Event::SignedIn(1)]);
            r.close(at(100)).unwrap();
            let mut sealed = [0; MAX_ENTRY];
            let n = h.key.as_ref().unwrap().seal(Kind::Entry, &h.tenant, 1, &r.entry[..r.len], &mut sealed).unwrap();
            let old = [&1u64.to_be_bytes()[..], &sealed[..n]].concat();
            // one that it refuses
            (r.next, r.len) = (Some(3), 0);
            add(&mut r, [Event::SignedIn(2)]);
            let (job, _) = r.need(&h, at(500), &mut out).unwrap();
            let n = refusal.encode(&mut b).unwrap();
            r.replied(&h, job, Some(&b[..n]), at(500));
            assert_eq!((r.need(&h, at(500 + RETRY_SECS - 1), &mut out), r.flaw(&h, at(500))), (None, Some(flaw)));
            let (job, _) = r.need(&h, at(500 + RETRY_SECS), &mut out).unwrap();
            let mut page = heqk_idstore::PageBuilder::new(&mut b).unwrap();
            assert!(page.add(&old));
            let n = page.finish();
            r.replied(&h, job, Some(&b[..n]), at(500 + RETRY_SECS));
            assert_eq!((r.last(), r.before), (Some(1), at(500).clock));
            // after a start only the store knows it
            let mut fresh = Record::new();
            let (job, _) = fresh.need(&h, at(0), &mut out).unwrap();
            fresh.replied(&h, job, Some(&b[..n]), at(0));
            assert_eq!((fresh.last(), fresh.before), (Some(1), at(100).clock));
        }
    }

    /// Old enough to be deleted excuses only what is missing before the first entry that was read, and never a gap behind it.
    #[test]
    fn a_gap_is_told() {
        let entry = |number, before| Entry { number, flaws: 0, missed: [0; CLASSES], changes: 0, at: None, before, events: &[] };
        let now = 10 * KEPT_SECS;
        let (deleted, there) = (Some(now - KEPT_SECS), Some(now - KEPT_SECS + 1));
        let first = |from, number, before| Check::new(from).follows(&entry(number, before), Some(now));
        assert_eq!([first(0, 1, None), first(1, 1, None), first(5, 5, there)], [true; 3]);
        assert_eq!([first(0, 7, deleted), first(0, 7, there), first(0, 7, None)], [true, false, false]);
        // one that was not asked for
        assert_eq!([first(5, 4, deleted), first(5, 4, there)], [false; 2]);
        let mut check = Check::new(0);
        assert!(check.follows(&entry(7, deleted), Some(now)) && check.follows(&entry(8, deleted), Some(now)));
        // 9 is missing, however old it is; then it goes on from there
        assert!(!check.follows(&entry(10, deleted), Some(now)) && check.follows(&entry(11, deleted), Some(now)));
        // without a clock nothing is excused
        assert!(!Check::new(0).follows(&entry(7, deleted), None));
    }

    /// Written down once, so that no later version makes the stored records unreadable without anybody noticing.
    #[test]
    fn the_stored_form_does_not_change() {
        use sha2::Digest;
        // added later, so not in the sum: what was stored before has to stay as it was
        let (new, old): (Vec<_>, Vec<_>) = all().into_iter().partition(|e| matches!(e, Event::Changed { what: What::HardwareOnly | What::NewOwner | What::OwnerAsked | What::OwnerKept, .. }));
        for (e, code) in new.into_iter().zip([10, 11, 12, 13]) {
            assert_eq!(write(&[e])[HEAD + 8..HEAD + 12], [6, code, 0, 0], "{e:?}");
        }
        let mut buf = Vec::new();
        for e in old {
            buf.extend(write(&[e]));
        }
        let digest: std::string::String = sha2::Sha256::digest(&buf).iter().take(8).map(|b| std::format!("{b:02x}")).collect();
        assert_eq!(digest, "bba86eb8c7f0e463");
    }
}
