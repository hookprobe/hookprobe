// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! One customer's sign-in as a whole (ADR 0092).
//!
//! `heqk_iam` and `heqk_idlog` check; both leave duties to their caller, and an independent review found that the
//! mistakes are made there. This crate does those duties once: the order of remembering, writing and applying, the change
//! that waits for a second admin, the sessions, and the events. It has no network, no disk, no clock and no randomness of
//! its own. Its caller brings all four:
//!
//! 0. Make a [`Host::empty`] where it stays, best in a static, and [`Host::start`] it there: it is too big for a small stack.
//! 1. Ask [`Host::need`] after every call and once a second, and do what it says:
//!    [`Need::Keep`]: keep the note in the device's sealed store, whole and in place of the one before, and call
//!    [`Host::kept`] when it is safely there, not only in a cache. Never let an older note end up over a newer one;
//!    [`Need::Send`]: send the bytes to the identity store, and give its answer (or
//!    `None`) to [`Host::replied`], again and again while that says `true`. Give back the [`Job`] with it. [`Need::Tell`]: put the events on record,
//!    which [`record`] does.
//! 2. Give a fresh random number wherever one is asked for. Without a source that is known to be random, do not call.
//! 3. Give every browser a random visitor number in a cookie, and the session token in another one (`Secure`, `HttpOnly`,
//!    `SameSite=Strict`), and take requests only from the site's own origin.
//!    The token is the caller's own number: put the sign-in on record first, and only then give the token to the browser. If the
//!    record cannot be written, call [`Host::sign_out`]. So nobody holds a token that works without a record.
//! 4. Call [`Host::owner_change`] and [`Host::resume`] only for somebody who is at the device or has proven the owner key:
//!    the one of [`Host::owner`], which may be a newer one than that of [`Host::start`].
//! 5. Tell a stranger only "refused". The reasons come out of [`Host::event`]; [`Event::alert`] says which of them somebody
//!    must be told about at once.
//!    [`Host::enter`] asks for the signature of the touch that enrolled: the visitor's number alone is no secret, because another
//!    site of the same domain can plant a cookie.
//! 6. Give the clock only when it is set and a second source agrees, otherwise `None`. Without a clock nobody is in and nothing
//!    changes; so the owner's own way to the device must not lead through here.
//! 7. Say with [`Host::not_permitted`] when a role does not allow something elsewhere in the product.
//!
//! After a start nobody gets in before the store has given everything. Later it may stop answering: whoever has signed in stays
//! signed in, and others can sign in. Only changes wait. An
//! approved change is never let go: it is in the note before it is sent, and the same bytes are sent until the store has
//! them, also after a power cut. Meanwhile the person it takes something from is out.
//!
//! A note that is gone for good (another device, a broken store) is no first start either: with [`Start::NoNote`] the chain is
//! read and nobody gets in, until the owner key has signed that it ends where it should ([`Host::the_end`], [`Host::resume`]).
//!
//! All of a [`Host`] is in the [`Host`]: it borrows nothing and points to nothing. An isolated server can work on a copy and keep
//! it after every call that ended well, so that a crash does not give anybody fresh tries at guessing.
//!
//! A customer with 16 people takes about 60 KB. The calls need less than 16 KB of stack (measured on x86-64, release build).
//!
//! Not kept over a restart: sessions, open questions, a proposal that waits for a second admin, what [`watch`] has counted,
//! and how far each passkey has counted since the last change it signed. An older copy of a passkey is therefore noticed for
//! certain only while the device runs.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

pub mod record;
pub mod watch;

use heqk_iam::{Author, Desk, Ended, Refusal, Session, Step, Time, Visitor, Waiting, Why, ANSWER_SECS};
use heqk_idlog::{Change, Head, Log, Memory, Op, OwnerAsked, Passkey, Proof, Refused, Role, Site, Touch, MAX_RECORD, OWNER};
use heqk_idstore::{CustomerKey, Kind, Reply, Request, MAX_NAME, SEAL};
use sha2::{Digest, Sha256};
use watch::{Finding, Seen, Watch};

/// Sessions of one person at the same time. One more, and the one unused for longest ends.
pub const PER_PERSON: usize = 4;
/// Between two tries when the store does not answer.
pub const RETRY_SECS: u64 = 2;
/// A job without an answer is given again after this, under a new number.
pub const JOB_SECS: u64 = 60;
/// The longest note: version, customer, number and digest of the last change, and the change that is being written.
pub const MAX_NOTE: usize = NOTE_HEAD + heqk_idstore::MAX_RECORD;
/// The longest `https://` name of a site.
pub const MAX_ORIGIN: usize = 128;
const NOTE_HEAD: usize = 1 + 16 + 8 + 32;
const NOTE_VERSION: u8 = 1;
/// What the owner key signs when a note is gone: this, customer, number and digest of the last change, its time, and the random
/// number of this start.
const END: &[u8; 8] = b"HQIDEND1";
const END_LEN: usize = 8 + 16 + 8 + 32 + 8 + 32;
/// Places for events: refusals, which any stranger can cause; what people who are inside cause; attacks; changes and stops.
/// None of them takes the place of another.
const PLACES: [usize; 4] = [12, 8, 8, 4];
const ATTACKS: usize = 2;
const EVENTS: usize = 32;

/// The areas of [`Kind::Probing`](watch::Kind::Probing) that belong to this crate. The caller's own begin at 16.
const PEOPLE: u8 = 1;
const SECOND: u8 = 2;
const NAMES: u8 = 3;
const CHANGES: u8 = 4;
const RECORD: u8 = 5;

const _: () = assert!(MAX_RECORD + SEAL <= heqk_idstore::MAX_RECORD && heqk_idstore::MAX_REQUEST <= MAX_NOTE);

/// How a customer starts.
#[derive(Clone, Copy, Debug)]
pub enum Start<'n> {
    /// The very first time. **Never because a note is missing:** without it an old copy of the database, or an empty one,
    /// looks like the present one.
    First,
    /// With the note that was kept last.
    Kept(&'n [u8]),
    /// The note is gone for good, or is an old one. Raise an alert. With a fresh random number: the owner's signature is good
    /// for this start only, and not again when a note is lost another time.
    NoNote([u8; 32]),
}

/// Which request an answer belongs to. An answer to an older one is ignored.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Job(u64);

/// What the caller has to do now. The bytes are in its buffer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Need {
    /// Nothing, or what was asked for last is not done yet.
    Nothing,
    /// Keep a note of this length outside the database, sealed, in place of the one before. Then [`Host::kept`].
    Keep(Job, usize),
    /// Send this many bytes to the store. Then [`Host::replied`].
    Send(Job, usize),
    /// Take every [`Host::event`] and put it on record. Then ask again. A change is only done when it has been told, or a power
    /// cut would hide it; other events do not hold anything up.
    Tell,
}

/// Why something was not done.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum No {
    /// The customer's chain is not loaded.
    NotLoaded,
    /// An alarm has stopped all changes.
    Stopped,
    /// Another change is being written. Try again.
    Busy,
    /// No such session.
    NotSignedIn,
    /// The session is over.
    Ended(Ended),
    /// Not with this role.
    NotAllowed,
    /// This does not wait for a second admin (any more).
    NothingWaits,
    /// Another admin's proposal waits already.
    AnotherWaits,
    Refused(Refusal),
}

/// What stops this customer's changes until a person has looked at it. Each of them is an alert.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Alarm {
    /// The store has fewer changes than this device remembers. Nobody gets in.
    RolledBack,
    /// The store has something with this number that this customer's device did not write.
    Foreign(u64),
    /// The store has a genuine change with this number that the note does not know. The note is an old one, or a second machine
    /// writes for this customer. Somebody may have been removed by it: nobody gets in. Start again with the right note.
    OldNote(u64),
    /// There is no note. Nobody gets in before the owner key has signed [`Host::the_end`].
    NoNote,
    /// The store twice refused a change that fits what it has.
    NotTaken,
    /// The change in the note, or one the store has kept, does not fit. Must not happen.
    Own,
}

/// For the component watch (ADR 0092 D7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Health {
    /// The chain is being read. After a start nobody gets in until that is done.
    Loading,
    /// A change is being written. If this lasts, the store does not answer.
    Writing,
    Ready,
    Stopped(Alarm),
}

/// What a change did. For the record, by numbers only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum What {
    Invited,
    Enrolled,
    KeyAdded,
    KeyRemoved,
    Role(Role),
    Lent(Role, u64),
    Recovered,
    Removed,
    Reviewed,
    /// From now on only hardware keys for admins.
    HardwareOnly,
    /// Another owner key counts from now on.
    NewOwner,
    /// The old one is said to be lost, and another one takes its place in [`heqk_idlog::OWNER_WAIT_SECS`].
    OwnerAsked,
    /// That was stopped.
    OwnerKept,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    SignedIn(u64),
    SignedOut(u64),
    SessionEnded(u64, Ended),
    Refused(Refusal),
    /// Somebody proposes a change that takes a second admin.
    Proposed { by: u64 },
    /// `by`: 0 is the owner key. `admin_less`: `whom` was an admin and is not one any more, or cannot get in as one. After a
    /// power cut the same change may be told twice.
    Changed { number: u64, by: u64, whom: u64, what: What, admin_less: bool },
    /// The store refused a change: it is read again.
    Reloading,
    Stopped(Alarm),
    /// The owner key has said that the chain ends rightly with this change.
    Resumed(u64),
    /// This looks like an attack.
    Attack(Finding),
    /// This person gives themselves a name. The record has numbers only, so who a number is has to be on record too.
    Named(u64),
    /// An admin deletes a name.
    NameDropped { by: u64, whom: u64 },
}

impl Event {
    /// Must somebody be told at once?
    pub fn alert(&self) -> bool {
        match self {
            Event::Stopped(_) | Event::Resumed(_) | Event::Attack(_) => true,
            // Somebody gets in, an owner key may change, or something cannot be undone: a device that was left open is enough for it.
            Event::Changed { by, what, admin_less, .. } => *by == OWNER || *admin_less || matches!(what, What::Invited | What::Recovered | What::HardwareOnly | What::OwnerAsked | What::OwnerKept | What::NewOwner),
            Event::Refused(r) => match r.why {
                // with a name it is an attack as well, and told there
                Why::CopiedKey => r.user.is_none(),
                // the clock is wrong, or was: only the owner key can put it right
                Why::Change(Refused::Time | Refused::Ahead) => true,
                _ => false,
            },
            _ => false,
        }
    }

    /// Whose doing it is, where one person could do a lot of it.
    fn person(&self) -> Option<u64> {
        match self {
            Event::SignedIn(user) | Event::SignedOut(user) | Event::SessionEnded(user, _) | Event::Named(user) => Some(*user),
            Event::Refused(r) => r.user,
            _ => None,
        }
    }

    /// Something that only an admin can cause.
    fn of_admin(&self) -> bool {
        matches!(self, Event::Proposed { .. } | Event::NameDropped { .. })
    }

    fn class(&self) -> usize {
        match self {
            Event::Refused(_) => 0,
            Event::Attack(_) => ATTACKS,
            Event::Changed { .. } | Event::Stopped(_) | Event::Resumed(_) => 3,
            _ => 1,
        }
    }
}

/// What became of an approved change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Accepted {
    /// It is being written. Ask [`Host::written`].
    Writing([u8; 32]),
    /// Another admin has to approve it as well.
    WaitsForSecond,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Written {
    Yes,
    /// It is in the note, so it will be, as soon as the store answers. Never say "failed".
    WillBe,
    /// It is not even in the note. A power cut now, and it never happened.
    NotYet,
    /// Not known here.
    Unknown,
}

/// A change that waits for a second admin. Show all of it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Proposal<'c> {
    pub change: Change<'c>,
    /// For [`Host::ask_second`]: this change, and no other.
    pub digest: [u8; 32],
    /// Who last opened the account of the person who becomes admin (a number, 0 is the owner key), and when. Whoever
    /// opened it may hold it.
    pub opened: Option<(u64, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    /// Reading the chain, from the end of what is known.
    Load,
    /// The note has to be kept before the next step.
    Keep(Then),
    Write,
    Ready,
    Stopped(Alarm),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Then {
    Write,
    Ready,
}

/// The change that is being written.
#[derive(Clone, Copy)]
struct Pending {
    digest: [u8; 32],
    /// Whose access it takes away.
    whom: Option<u64>,
    /// Of the sealed record.
    len: usize,
}

struct Open {
    token: [u8; 32],
    /// The browser that signed in.
    visitor: [u8; 16],
    used: u64,
    session: Session,
}

/// Somebody who has just enrolled, for [`Host::enter`].
struct Fresh {
    visitor: [u8; 16],
    digest: [u8; 32],
    /// Of the signature of their touch.
    touch: [u8; 32],
    session: Session,
}

/// The site, as a [`Site`] of our own.
struct Name {
    origin: [u8; MAX_ORIGIN],
    len: usize,
    rp_id_hash: [u8; 32],
}
impl Name {
    fn new(site: Site) -> Option<Self> {
        let mut origin = [0; MAX_ORIGIN];
        origin.get_mut(..site.origin.len())?.copy_from_slice(site.origin.as_bytes());
        Some(Name { origin, len: site.origin.len(), rp_id_hash: *site.rp_id_hash })
    }
    /// Damaged, it is a site that nobody has a passkey for.
    fn get(&self) -> Site<'_> {
        Site { origin: self.origin.get(..self.len).and_then(|o| core::str::from_utf8(o).ok()).unwrap_or(""), rp_id_hash: &self.rp_id_hash }
    }
}

/// One customer: `U` people, `K` passkeys, `Q` open questions, `S` sessions (at least [`PER_PERSON`] for everybody).
pub struct Host<const U: usize, const K: usize, const Q: usize, const S: usize> {
    tenant: [u8; 16],
    site: Name,
    /// `None`: not started.
    key: Option<CustomerKey>,
    log: Log<U, K>,
    desk: Desk<Q>,
    state: State,
    /// The store has given everything once, and the note knew all of it.
    complete: bool,
    /// The last answer to [`Host::need`] was [`Need::Tell`].
    said: bool,
    job: Option<(Job, u64)>,
    jobs: u64,
    /// How many records of the page have been read.
    read: usize,
    /// The random number of a start without a note.
    start: [u8; 32],
    retry: u64,
    /// The store has refused the change once.
    refused: bool,
    sessions: [Option<Open>; S],
    fresh: Option<Fresh>,
    second: Option<Waiting>,
    pending: Option<Pending>,
    /// Its record, as the store and the note get it.
    sealed: [u8; heqk_idstore::MAX_RECORD],
    last: Option<[u8; 32]>,
    /// A record that is being looked at.
    record: [u8; MAX_RECORD],
    watch: Watch<U>,
    events: [Option<Event>; EVENTS],
    missed: [u32; record::CLASSES],
}

const NOWHERE: Head = Head { number: u64::MAX, digest: [0; 32] };

fn hash(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// (whom, what)
fn told(c: &Change) -> (u64, What) {
    match c.op {
        Op::Invite { .. } => (c.number, What::Invited),
        Op::Enrol { .. } => (c.author, What::Enrolled),
        Op::AddKey { .. } => (c.author, What::KeyAdded),
        Op::RemoveKey { user, .. } => (user, What::KeyRemoved),
        Op::SetRole { user, role } => (user, What::Role(role)),
        Op::Lend { user, role, until } => (user, What::Lent(role, until)),
        Op::Recover { user, .. } => (user, What::Recovered),
        Op::RemoveUser { user } => (user, What::Removed),
        Op::Review => (c.author, What::Reviewed),
        Op::HardwareOnly => (c.author, What::HardwareOnly),
        Op::NewOwner { .. } => (c.author, What::NewOwner),
        Op::AskOwner { .. } => (c.author, What::OwnerAsked),
        Op::KeepOwner => (c.author, What::OwnerKept),
    }
}

/// The digest of a record's change, and the change.
fn read(record: &[u8]) -> Option<([u8; 32], Change<'_>)> {
    let raw = heqk_idlog::split(record)?.0;
    Some((hash(raw), heqk_idlog::decode(raw)?))
}

/// Whose access this change takes away, or may.
fn takes(c: &Change) -> Option<u64> {
    let (whom, what) = told(c);
    matches!(what, What::KeyRemoved | What::Role(_) | What::Recovered | What::Removed).then_some(whom)
}

impl<const U: usize, const K: usize, const Q: usize, const S: usize> Host<U, K, Q, S> {
    /// Nobody's yet: it does nothing and lets nobody in before [`start`](Self::start).
    pub const fn empty() -> Self {
        const { assert!(S / PER_PERSON >= U, "a session too few: people would end each other's") };
        Host {
            tenant: [0; 16],
            site: Name { origin: [0; MAX_ORIGIN], len: 0, rp_id_hash: [0; 32] },
            key: None,
            log: Log::new([0; 16], [0; 32]),
            desk: Desk::new(),
            state: State::Load,
            complete: false,
            said: false,
            job: None,
            jobs: 0,
            read: 0,
            start: [0; 32],
            retry: 0,
            refused: false,
            sessions: [const { None }; S],
            fresh: None,
            second: None,
            pending: None,
            sealed: [0; heqk_idstore::MAX_RECORD],
            last: None,
            record: [0; MAX_RECORD],
            watch: Watch::new(),
            events: [None; EVENTS],
            missed: [0; record::CLASSES],
        }
    }

    /// `owner`: the customer's FIRST owner key, always. Once. `false`: it has started already, the site's name is longer than [`MAX_ORIGIN`], or this is not a note of this customer. Raise an alert then; it stays empty, and
    /// may be started without the note.
    pub fn start(&mut self, tenant: [u8; 16], owner: [u8; 32], site: Site, key: CustomerKey, start: Start) -> bool {
        let Some(site) = Name::new(site) else { return false };
        if self.key.is_some() || !self.log.start(tenant, owner) {
            return false;
        }
        (self.tenant, self.site) = (tenant, site);
        let known = match start {
            Start::First => true,
            Start::Kept(note) => self.remember(&key, note).is_some(),
            // An end that no chain reaches: everything in it is read, and it is never complete.
            Start::NoNote(random) => {
                self.start = random;
                self.log.remember(Memory { head: NOWHERE, next: None });
                true
            }
        };
        self.key = known.then_some(key);
        known
    }

    // ------------------------------------------------------------ the note

    fn note(&self, out: &mut [u8; MAX_NOTE]) -> Option<usize> {
        let head = self.log.memory().head;
        let sealed = self.sealed.get(..self.pending.map_or(0, |p| p.len))?;
        let len = NOTE_HEAD.checked_add(sealed.len())?;
        let mut rest = out.get_mut(..len)?;
        for part in [&[NOTE_VERSION][..], &self.tenant, &head.number.to_be_bytes(), &head.digest, sealed] {
            let (here, after) = rest.split_at_mut_checked(part.len())?;
            here.copy_from_slice(part);
            rest = after;
        }
        Some(len)
    }

    fn remember(&mut self, key: &CustomerKey, note: &[u8]) -> Option<()> {
        let (version, rest) = note.split_first()?;
        let (tenant, rest) = rest.split_first_chunk::<16>()?;
        let (number, rest) = rest.split_first_chunk::<8>()?;
        let (digest, sealed) = rest.split_first_chunk::<32>()?;
        if *version != NOTE_VERSION || *tenant != self.tenant {
            return None;
        }
        let head = Head { number: u64::from_be_bytes(*number), digest: *digest };
        if !sealed.is_empty() {
            self.sealed.get_mut(..sealed.len())?.copy_from_slice(sealed);
            let n = key.open(Kind::Change, &self.tenant, head.number.checked_add(1)?, sealed, &mut self.record)?;
            let (digest, change) = read(self.record.get(..n)?)?;
            self.pending = Some(Pending { digest, whom: takes(&change), len: sealed.len() });
        }
        self.log.remember(Memory { head, next: self.pending.map(|p| p.digest) });
        Some(())
    }

    /// Where the chain ends that the store has, for the owner key to sign: only after [`Alarm::NoNote`]. The owner's tool says
    /// in words what it is. **The store may be an old copy.** Only the owner can know whether changes are missing.
    pub fn the_end(&self) -> Option<[u8; END_LEN]> {
        if self.state != State::Stopped(Alarm::NoNote) {
            return None;
        }
        let (head, mut out) = (self.log.head(), [0; END_LEN]);
        let parts = [&END[..], &self.tenant, &head.number.to_be_bytes(), &head.digest, &self.log.last().to_be_bytes(), &self.start];
        for (o, b) in out.iter_mut().zip(parts.into_iter().flatten()) {
            *o = *b;
        }
        Some(out)
    }

    /// The owner key's signature of [`Self::the_end`]. `false`: it is not that. Afterwards there is a note again.
    pub fn resume(&mut self, signature: &[u8; 64]) -> bool {
        if !self.the_end().is_some_and(|text| self.log.owner_signed(&text, signature)) {
            return false;
        }
        let head = self.log.head();
        self.log.remember(Memory { head, next: None });
        // Read once more: what came in the meantime was not signed for.
        self.state = State::Load;
        self.tell(Event::Resumed(head.number));
        true
    }

    /// The owner key that counts now. `None`: not known yet.
    pub fn owner(&self) -> Option<&[u8; 32]> {
        self.complete.then(|| self.log.owner()).flatten()
    }

    /// The person whom the owner key alone may let in again ([`Log::way_back`]). A service that offers that to somebody who has
    /// shown the owner key and nothing else offers it for this person only, or a copy of the key would be a way to one more admin.
    pub fn way_back(&self) -> Option<u64> {
        self.complete.then(|| self.log.way_back()).flatten()
    }

    /// Does an admin of this customer need hardware keys ([`Log::hardware_only`])? A partner looks after others only then. `None`:
    /// not known yet, and that is no "no".
    pub fn hardware_only(&self) -> Option<bool> {
        self.complete.then(|| self.log.hardware_only()).flatten()
    }

    // ------------------------------------------------------------ what the caller does for it

    /// What to do now.
    pub fn need(&mut self, time: Time, out: &mut [u8; MAX_NOTE]) -> Need {
        let untold = self.state == State::Keep(Then::Ready) && self.events.iter().flatten().any(|e| matches!(e, Event::Changed { .. }));
        // every other time at most: strangers can cause events all the time
        self.said = untold || !self.said && self.events.iter().any(Option::is_some);
        if self.said {
            return Need::Tell;
        }
        if self.key.is_none() {
            return Need::Nothing;
        }
        if self.job.is_some_and(|(_, until)| time.up < until) || time.up < self.retry {
            return Need::Nothing;
        }
        let (tenant, number) = (self.tenant, self.next());
        let n = match self.state {
            State::Ready | State::Stopped(_) => None,
            State::Keep(_) => self.note(out),
            State::Load => Request::Read { tenant, from: number }.encode(out),
            State::Write => self.pending.and_then(|p| self.sealed.get(..p.len)).and_then(|record| Request::Add { tenant, number, record }.encode(out)),
        };
        let Some(n) = n else { return Need::Nothing };
        self.jobs = self.jobs.wrapping_add(1);
        let job = Job(self.jobs);
        (self.job, self.read) = (Some((job, time.up.saturating_add(JOB_SECS))), 0);
        if matches!(self.state, State::Keep(_)) { Need::Keep(job, n) } else { Need::Send(job, n) }
    }

    fn done(&mut self, job: Job) -> bool {
        self.job.take_if(|(open, _)| *open == job).is_some()
    }

    /// The note of [`Need::Keep`] is safely kept.
    pub fn kept(&mut self, job: Job) {
        if let (true, State::Keep(then)) = (self.done(job), self.state) {
            self.state = match then {
                Then::Write => State::Write,
                Then::Ready => State::Ready,
            };
        }
    }

    /// The store's answer to [`Need::Send`]. `None`: there was none, or the connection broke. `true`: call again with the same
    /// answer. One change is checked in a call, because a check of signatures takes long and a page has many.
    #[must_use]
    pub fn replied(&mut self, job: Job, reply: Option<&[u8]>, time: Time) -> bool {
        if self.job.is_none_or(|(open, _)| open != job) {
            return false;
        }
        let reply = reply.and_then(Reply::decode);
        if let (State::Load, Some(Reply::Page(mut page))) = (self.state, reply) {
            if let Some(sealed) = page.nth(self.read) {
                self.read = self.read.saturating_add(1);
                if self.take_in(sealed) {
                    return true;
                }
            } else if self.read == 0 {
                self.loaded();
            }
            self.job = None;
            return false;
        }
        self.job = None;
        self.answered(reply, time);
        false
    }

    /// The next record of the chain. `false`: stopped.
    fn take_in(&mut self, sealed: &[u8]) -> bool {
        let number = self.next();
        let Some(n) = self.key.as_ref().and_then(|k| k.open(Kind::Change, &self.tenant, number, sealed, &mut self.record)) else {
            // Not from here. It stops changes, but does not lock people out: one row would be enough for that.
            self.complete |= self.log.is_current();
            self.hold();
            self.stop(Alarm::Foreign(number));
            return false;
        };
        let good = self.apply(n).is_some();
        if !good {
            self.complete = false;
            self.stop(Alarm::OldNote(number));
        }
        good
    }

    fn answered(&mut self, reply: Option<Reply>, time: Time) {
        match (self.state, reply) {
            (State::Write, Some(Reply::Kept)) => match self.mine().and_then(|n| self.apply(n)) {
                Some(()) => self.state = State::Keep(Then::Ready),
                None => self.stop(Alarm::Own),
            },
            // Somebody else wrote, or the store lost something. Look, and try once more.
            (State::Write, Some(Reply::Taken | Reply::Gap)) if !self.refused => {
                self.refused = true;
                self.state = State::Load;
                self.tell(Event::Reloading);
            }
            (State::Write, Some(Reply::Taken | Reply::Gap)) => self.stop(Alarm::NotTaken),
            (State::Load | State::Write, _) => self.retry = time.up.saturating_add(RETRY_SECS),
            _ => {}
        }
    }

    /// Go on after somebody has looked at an alarm.
    pub fn reload(&mut self) {
        if let State::Stopped(_) = self.state {
            (self.state, self.refused) = (State::Load, false);
        }
    }

    pub fn health(&self) -> Health {
        match self.state {
            State::Load if !self.complete || self.pending.is_none() => Health::Loading,
            State::Load | State::Write | State::Keep(Then::Write) => Health::Writing,
            // the change is done, only the note about it is not
            State::Ready | State::Keep(Then::Ready) => Health::Ready,
            State::Stopped(alarm) => Health::Stopped(alarm),
        }
    }

    /// How many changes the chain has, as far as it has been read.
    pub fn changes(&self) -> u64 {
        self.log.head().number
    }

    /// The next event, the oldest first.
    pub fn event(&mut self) -> Option<Event> {
        let first = self.events.first_mut()?.take();
        self.events.rotate_left(1);
        first
    }

    /// How many events found no room since the last call: refusals, what signed-in people did, attacks, changes.
    pub fn missed(&mut self) -> [u32; record::CLASSES] {
        core::mem::take(&mut self.missed)
    }

    fn next(&self) -> u64 {
        self.log.head().number.saturating_add(1)
    }

    /// The store has given everything it has.
    fn loaded(&mut self) {
        if !self.log.is_current() {
            return self.stop(if self.log.memory().head == NOWHERE { Alarm::NoNote } else { Alarm::RolledBack });
        }
        self.complete = true;
        if self.pending.is_none() {
            self.state = State::Keep(Then::Ready);
            return;
        }
        // Proven, and in the note, but not there. The same one again: another one in its place could end the chain, if this
        // one is still on its way.
        if self.hold() { self.state = State::Write } else { self.stop(Alarm::Own) }
    }

    /// Take note of the pending record's touches, before anybody signs in: it stays good while their passkeys count on.
    fn hold(&mut self) -> bool {
        self.mine().and_then(|n| self.record.get(..n)).is_some_and(|r| self.log.accept(r, &self.site.get()).is_ok())
    }

    /// Open the pending record. Returns its length.
    fn mine(&mut self) -> Option<usize> {
        let sealed = self.sealed.get(..self.pending?.len)?;
        self.key.as_ref()?.open(Kind::Change, &self.tenant, self.log.head().number.checked_add(1)?, sealed, &mut self.record)
    }

    /// Take over the record that is being looked at.
    fn apply(&mut self, len: usize) -> Option<()> {
        // somebody whose passkeys were all taken back has the role only on paper
        let admin = |log: &Log<U, K>, user: u64| log.users().any(|u| u == (user, Role::Admin)) && log.keys(user).next().is_some();
        let record = self.record.get(..len)?;
        let (digest, change) = read(record)?;
        let (whom, what) = told(&change);
        let (was, known) = (admin(&self.log, whom), self.log.memory().head.number);
        self.log.apply(record, &self.site.get()).ok()?;
        if change.number > known {
            // Only the announced one can be new. Also after a restart: nobody has been told of it yet.
            let e = Event::Changed { number: change.number, by: change.author, whom, what, admin_less: was && !admin(&self.log, whom) };
            (self.pending, self.last) = (None, Some(digest));
            self.tell(e);
        }
        Some(())
    }

    /// No more changes. A change that is being written stays, and whom it concerns stays out.
    fn stop(&mut self, alarm: Alarm) {
        self.state = State::Stopped(alarm);
        self.tell(Event::Stopped(alarm));
    }

    fn tell(&mut self, e: Event) {
        let room = self.room(e.class()) > 0;
        match self.events.iter_mut().find(|e| e.is_none()).filter(|_| room) {
            Some(place) => *place = Some(e),
            None => {
                if let Some(n) = self.missed.get_mut(e.class()) {
                    *n = n.saturating_add(1);
                }
            }
        }
    }

    /// How many more events of this class find a place.
    fn room(&self, class: usize) -> usize {
        let used = self.events.iter().flatten().filter(|e| e.class() == class).count();
        PLACES.get(class).map_or(0, |most| most.saturating_sub(used))
    }

    fn saw(&mut self, seen: Seen, v: Visitor, time: Time) {
        // Without a place it is not said now, and so again at the next occasion instead of in an hour.
        let say = self.room(ATTACKS) >= watch::MOST;
        for f in self.watch.see(seen, v.address(), time.up, say).into_iter().flatten() {
            self.tell(Event::Attack(f));
        }
    }

    // ------------------------------------------------------------ what people do

    /// Is the state known that people are judged by? A store that stopped answering does not change that.
    fn known(&self) -> Result<(), No> {
        if self.complete { Ok(()) } else { Err(No::NotLoaded) }
    }

    fn free(&self) -> Result<(), No> {
        self.known()?;
        match self.state {
            State::Ready => Ok(()),
            State::Stopped(_) => Err(No::Stopped),
            _ => Err(No::Busy),
        }
    }

    /// The change that takes something from this person is proven. The store being slow does not give more time.
    fn on_the_way_out(&self, user: u64) -> bool {
        self.pending.is_some_and(|p| p.whom == Some(user))
    }

    fn no<T>(&mut self, r: Result<T, Refusal>, v: Visitor, time: Time) -> Result<T, No> {
        r.map_err(|r| {
            self.tell(Event::Refused(r));
            let seen = match r.why {
                Why::CopiedKey => r.user.map(Seen::CopiedKey),
                Why::Unknown | Why::Answer(_) | Why::Change(Refused::Proof) => Some(Seen::Refused),
                Why::Change(Refused::NotAllowed) => r.user.map(|u| Seen::NotPermitted(u, CHANGES)),
                _ => None,
            };
            if let Some(seen) = seen {
                self.saw(seen, v, time);
            }
            No::Refused(r)
        })
    }

    /// `ask` for a page that asks by itself, such as one that looks for news every minute: the answer is the same, but it is no
    /// sign that somebody is there, so the idle time of this session goes on. Without it, a page left open would keep an admin in for
    /// 12 hours instead of 15 minutes. The page says of itself that nobody has done anything; for a request that does not say so,
    /// somebody is there. So a wrong word here can only end a session sooner.
    pub fn by_itself<R>(&mut self, token: &[u8; 32], ask: impl FnOnce(&mut Self) -> R) -> R {
        let token = hash(token);
        let before = self.sessions.iter().flatten().find(|s| s.token == token).map(|s| (s.used, s.session));
        let answer = ask(self);
        if let (Some(before), Some(open)) = (before, self.sessions.iter_mut().flatten().find(|s| s.token == token)) {
            (open.used, open.session) = before;
        }
        answer
    }

    /// Whose session this is, and the role that person has now. Ask at every request, and never keep the answer.
    pub fn who(&mut self, token: &[u8; 32], v: Visitor, time: Time) -> Result<(u64, Role), No> {
        self.session(token, v, time).map(|(s, role)| (s.user, role))
    }

    fn session(&mut self, token: &[u8; 32], v: Visitor, time: Time) -> Result<(Session, Role), No> {
        self.known()?;
        let token = hash(token);
        let Some(slot) = self.sessions.iter_mut().find(|s| s.as_ref().is_some_and(|s| s.token == token)) else { return Err(No::NotSignedIn) };
        let Some(open) = slot else { return Err(No::NotSignedIn) };
        let (user, elsewhere) = (open.session.user, open.visitor != v.id());
        let role = match open.session.check(&self.log, time) {
            Ok(role) => role,
            // The clock may come back. Until then nobody is in, and nobody is thrown out.
            Err(Ended::NoClock) => return Err(No::Ended(Ended::NoClock)),
            Err(e) => {
                *slot = None;
                self.tell(Event::SessionEnded(user, e));
                return Err(No::Ended(e));
            }
        };
        open.used = time.up;
        let session = open.session;
        if elsewhere {
            self.saw(Seen::SessionElsewhere(user), v, time);
        }
        if self.on_the_way_out(user) { Err(No::Busy) } else { Ok((session, role)) }
    }

    fn admin(&mut self, token: &[u8; 32], v: Visitor, time: Time, area: u8) -> Result<Session, No> {
        let (s, role) = self.session(token, v, time)?;
        if role != Role::Admin {
            self.not_permitted(s.user, area, v, time);
            return Err(No::NotAllowed);
        }
        Ok(s)
    }

    /// For the list of people. An admin who has not confirmed it for too long has only the role of a viewer until they do, and has
    /// to see it for that.
    fn looks(&mut self, token: &[u8; 32], v: Visitor, time: Time, area: u8) -> Result<Session, No> {
        let (s, role) = self.session(token, v, time)?;
        if self.sees(&s, role) {
            return Ok(s);
        }
        self.not_permitted(s.user, area, v, time);
        Err(No::NotAllowed)
    }

    fn sees(&self, s: &Session, role: Role) -> bool {
        role == Role::Admin || self.log.users().any(|u| u == (s.user, Role::Admin))
    }

    /// Somebody asked for something that their role does not allow. `area`: the caller's number for that part of the
    /// product, from 16 on.
    pub fn not_permitted(&mut self, user: u64, area: u8, v: Visitor, time: Time) {
        self.saw(Seen::NotPermitted(user, area), v, time);
    }

    /// The challenge for a sign-in.
    pub fn ask_sign_in(&mut self, v: Visitor, time: Time, random: [u8; 32]) -> Result<[u8; 32], No> {
        self.known()?;
        let r = self.desk.ask_sign_in(v, self.tenant, time, random);
        self.no(r, v, time)
    }

    /// `token`: 32 fresh random bytes. If this succeeds they are the session, for the browser's cookie. Only their digest
    /// stays here.
    pub fn sign_in(&mut self, v: Visitor, touch: &Touch, time: Time, token: &[u8; 32]) -> Result<(u64, Role), No> {
        self.known()?;
        let r = self.desk.sign_in(&mut self.log, v, touch, time, &self.site.get());
        let (session, role) = self.no(r, v, time)?;
        self.admit(session, role, v, time, token)
    }

    /// Sign in with the touch that approved one's own enrolment, instead of one more: once, from the same browser, within
    /// [`ANSWER_SECS`] of it, and only after the change is written ([`No::Busy`] until then: ask again). `signature`: the one of
    /// that touch, which only that browser has. `token`: as in [`sign_in`](Self::sign_in). [`No::NotSignedIn`]: sign in the usual way.
    pub fn enter(&mut self, v: Visitor, signature: &[u8], time: Time, token: &[u8; 32]) -> Result<(u64, Role), No> {
        self.known()?;
        let fresh = self.fresh.as_ref().filter(|f| f.visitor == v.id() && f.session.age(time) < ANSWER_SECS);
        let Some((touch, digest, mut session)) = fresh.map(|f| (f.touch, f.digest, f.session)) else { return Err(No::NotSignedIn) };
        if touch != hash(signature) {
            self.saw(Seen::Refused, v, time); // somebody has this visitor's number and nothing else
            return Err(No::NotSignedIn);
        }
        if self.pending.is_some_and(|p| p.digest == digest) {
            return Err(No::Busy);
        }
        let role = session.check(&self.log, time).map_err(No::Ended)?;
        let who = self.admit(session, role, v, time, token)?;
        self.fresh = None;
        Ok(who)
    }

    fn admit(&mut self, session: Session, role: Role, v: Visitor, time: Time, token: &[u8; 32]) -> Result<(u64, Role), No> {
        let user = session.user;
        if self.on_the_way_out(user) {
            return Err(No::Busy);
        }
        self.sweep(time);
        if self.sessions.iter().flatten().filter(|s| s.session.user == user).count() >= PER_PERSON {
            let oldest = self.sessions.iter_mut().filter(|s| s.as_ref().is_some_and(|s| s.session.user == user)).min_by_key(|s| s.as_ref().map(|s| s.used));
            if let Some(oldest) = oldest {
                *oldest = None;
                self.tell(Event::SignedOut(user));
            }
        }
        // There is one: everybody has at most `PER_PERSON`, and nobody is left who does not belong here.
        let place = self.sessions.iter_mut().find(|s| s.is_none()).ok_or(No::Refused(Refusal { why: Why::TooMany, user: Some(user) }))?;
        *place = Some(Open { token: hash(token), visitor: v.id(), used: time.up, session });
        self.tell(Event::SignedIn(user));
        self.saw(Seen::SignedIn(user), v, time);
        Ok((user, role))
    }

    /// End the sessions that are over but were not used since.
    fn sweep(&mut self, time: Time) {
        for i in 0..S {
            let Some(mut session) = self.sessions.get(i).and_then(Option::as_ref).map(|s| s.session) else { continue };
            match session.check(&self.log, time) {
                Ok(_) | Err(Ended::NoClock) => {}
                Err(e) => {
                    if let Some(slot) = self.sessions.get_mut(i) {
                        *slot = None;
                    }
                    self.tell(Event::SessionEnded(session.user, e));
                }
            }
        }
    }

    pub fn sign_out(&mut self, token: &[u8; 32]) {
        let token = hash(token);
        if let Some(s) = self.sessions.iter_mut().find(|s| s.as_ref().is_some_and(|s| s.token == token)).and_then(Option::take) {
            self.tell(Event::SignedOut(s.session.user));
        }
    }

    /// End every session of this person, for example after a laptop was lost.
    pub fn sign_out_everywhere(&mut self, token: &[u8; 32], v: Visitor, time: Time) -> Result<(), No> {
        let user = self.session(token, v, time)?.0.user;
        for slot in self.sessions.iter_mut().filter(|s| s.as_ref().is_some_and(|s| s.session.user == user)) {
            *slot = None;
        }
        self.fresh.take_if(|f| f.session.user == user);
        self.tell(Event::SignedOut(user));
        Ok(())
    }

    /// A fresh touch before something dangerous. `action`: the digest of exactly what will be done.
    pub fn ask_confirm(&mut self, token: &[u8; 32], v: Visitor, action: [u8; 32], time: Time, random: [u8; 32]) -> Result<[u8; 32], No> {
        let (s, _) = self.session(token, v, time)?;
        let r = self.desk.ask_confirm(v, &s, action, time, random);
        self.no(r, v, time)
    }

    /// The action that was confirmed, and the role of who confirmed it. Compare the action, and do it once.
    pub fn confirm(&mut self, token: &[u8; 32], v: Visitor, touch: &Touch, time: Time) -> Result<([u8; 32], Role), No> {
        let (s, role) = self.session(token, v, time)?;
        let r = self.desk.confirm(&mut self.log, v, &s, touch, time, &self.site.get());
        self.no(r, v, time).map(|action| (action, role))
    }

    /// Enrol with the invitation of this number.
    pub fn ask_enrol(&mut self, v: Visitor, invited: u64, time: Time, random: [u8; 32]) -> Result<[u8; 32], No> {
        self.free()?;
        let r = self.desk.ask_new_key(&self.log, v, Author::Invited(invited), time, random);
        self.no(r, v, time)
    }

    /// One more passkey for oneself.
    pub fn ask_new_key(&mut self, token: &[u8; 32], v: Visitor, time: Time, random: [u8; 32]) -> Result<[u8; 32], No> {
        self.free()?;
        let (s, _) = self.session(token, v, time)?;
        let r = self.desk.ask_new_key(&self.log, v, Author::Person(&s), time, random);
        self.no(r, v, time)
    }

    /// The new passkey. Next it has to approve its own change: the page asks for exactly that passkey.
    pub fn new_key(&mut self, v: Visitor, client_data: &[u8], attestation: &[u8], time: Time) -> Result<[u8; 32], No> {
        self.free()?;
        let r = self.desk.new_key(&self.log, v, client_data, attestation, time, &self.site.get());
        self.no(r, v, time)
    }

    /// A change of people, roles or keys. What each role may do is checked now and again at the end.
    pub fn ask_change(&mut self, token: &[u8; 32], v: Visitor, op: Op, time: Time) -> Result<[u8; 32], No> {
        self.free()?;
        let (s, _) = self.session(token, v, time)?;
        let r = self.desk.ask_change(&self.log, Author::Person(&s), v, op, time).map_err(|r| Refusal { user: Some(s.user), ..r });
        let challenge = self.no(r, v, time)?;
        self.not_taken(v, time)?; // nobody has to touch a key for nothing
        Ok(challenge)
    }

    /// A change that the owner key will sign. **Only for somebody who is at the device or has proven that key**: while this
    /// question is open, nobody else changes anything.
    pub fn owner_change(&mut self, v: Visitor, op: Op, time: Time) -> Result<[u8; 32], No> {
        self.free()?;
        let r = self.desk.ask_change(&self.log, Author::Owner, v, op, time);
        self.no(r, v, time)
    }

    /// The bytes of the change this visitor was asked to approve: what the owner key or the invitation signs.
    pub fn asked(&self, v: Visitor) -> Option<(&[u8], Change<'_>)> {
        self.desk.asked(v)
    }

    pub fn withdraw(&mut self, v: Visitor) {
        self.desk.withdraw(v);
    }

    pub fn approve(&mut self, v: Visitor, proof: &Proof, time: Time) -> Result<Accepted, No> {
        self.free()?;
        self.not_taken(v, time)?; // before the touch is taken note of, in place of the one that waits
        let author = self.desk.asked(v).map(|(_, c)| c.author).filter(|a| *a != OWNER);
        let enrolled = self.desk.asked(v).and_then(|(_, c)| Session::enrolled(&c, time));
        let r = self.desk.approve(&mut self.log, v, proof, self.second.as_ref(), time, &self.site.get(), &mut self.record).map_err(|r| Refusal { user: r.user.or(author), ..r });
        let step = self.no(r, v, time)?;
        let accepted = self.go_on(step, v, time)?;
        if let (Proof::Enrol(_, t), Accepted::Writing(digest), Some(session)) = (proof, accepted, enrolled) {
            self.fresh = Some(Fresh { visitor: v.id(), digest, touch: hash(t.signature), session });
        }
        Ok(accepted)
    }

    /// This visitor's change takes a second admin, and a proposal of somebody else waits for one already. That is not
    /// replaced: the second admin has it on their screen.
    fn not_taken(&mut self, v: Visitor, time: Time) -> Result<(), No> {
        let waits = self.second.as_ref().and_then(|w| w.open(&self.log, time)).map(|c| c.author);
        if self.desk.asked(v).is_some_and(|(_, c)| self.log.takes_two(&c) && waits.is_some_and(|by| by != c.author)) {
            self.desk.withdraw(v);
            return Err(No::AnotherWaits);
        }
        Ok(())
    }

    /// The change that waits for a second admin.
    pub fn waits(&mut self, token: &[u8; 32], v: Visitor, time: Time) -> Result<Proposal<'_>, No> {
        self.admin(token, v, time, SECOND)?;
        let w = self.second.as_ref().ok_or(No::NothingWaits)?;
        let (change, digest) = w.open(&self.log, time).zip(w.digest()).ok_or(No::NothingWaits)?;
        Ok(Proposal { change, digest, opened: self.log.opened(told(&change).0) })
    }

    /// Whoever proposed it takes it back.
    pub fn take_back(&mut self, token: &[u8; 32], v: Visitor, time: Time) -> Result<(), No> {
        let user = self.session(token, v, time)?.0.user;
        self.second.take_if(|w| w.change().is_some_and(|c| c.author == user)).map(|_| ()).ok_or(No::NothingWaits)
    }

    /// The caller has no way to a second admin: nothing waits for one any more.
    pub fn drop_proposal(&mut self) {
        self.second = None;
    }

    /// `shown`: the [`Proposal::digest`] of what this admin was shown.
    pub fn ask_second(&mut self, token: &[u8; 32], v: Visitor, shown: &[u8; 32], time: Time) -> Result<[u8; 32], No> {
        self.free()?;
        let s = self.admin(token, v, time, SECOND)?;
        let w = self.second.as_ref().filter(|w| w.digest() == Some(*shown)).ok_or(No::NothingWaits)?;
        let r = self.desk.ask_second(&self.log, v, &s, w, time);
        self.no(r, v, time)
    }

    pub fn approve_second(&mut self, v: Visitor, touch: &Touch, time: Time) -> Result<Accepted, No> {
        self.free()?;
        let w = self.second.as_ref().ok_or(No::NothingWaits)?;
        // whose passkey it is: the first admin's touch was good when it was kept, so a copy is this one
        let user = self.log.credential(touch.credential_id).map(|c| c.0);
        let r = self.desk.approve_second(&mut self.log, v, w, touch, time, &self.site.get(), &mut self.record).map_err(|r| Refusal { user: r.user.or(user), ..r });
        let step = self.no(r, v, time)?;
        self.go_on(step, v, time)
    }

    fn go_on(&mut self, step: Step, v: Visitor, time: Time) -> Result<Accepted, No> {
        const SPACE: No = No::Refused(Refusal { why: Why::Space, user: None });
        let (len, second) = match step {
            Step::Write(a) => (a.len, false),
            Step::Second(len) => (len, true),
        };
        let record = self.record.get(..len).ok_or(SPACE)?;
        let (digest, change) = read(record).ok_or(SPACE)?;
        let by = change.author;
        if second {
            let earlier = self.second.as_ref().filter(|w| w.open(&self.log, time).is_some()).map(Waiting::until);
            self.second = Waiting::new(&self.log, record, time, &self.site.get());
            if let (Some(w), Some(until)) = (&mut self.second, earlier) {
                w.not_after(until);
            }
            self.tell(Event::Proposed { by });
            return Ok(Accepted::WaitsForSecond);
        }
        let adds = matches!(change.op, Op::AddKey { .. });
        let whom = takes(&change);
        // It always has room: checked above.
        let len = self.key.as_ref().and_then(|k| k.seal(Kind::Change, &self.tenant, change.number, record, &mut self.sealed)).ok_or(SPACE)?;
        self.pending = Some(Pending { digest, whom, len });
        (self.second, self.retry, self.refused) = (None, 0, false);
        self.state = State::Keep(Then::Write);
        if adds {
            self.saw(Seen::KeyAdded(by), v, time);
        }
        Ok(Accepted::Writing(digest))
    }

    /// What became of the change of [`Accepted::Writing`]. Only the last one is known.
    pub fn written(&self, digest: &[u8; 32]) -> Written {
        if self.pending.is_some_and(|p| p.digest == *digest) {
            if self.state == State::Keep(Then::Write) { Written::NotYet } else { Written::WillBe }
        } else if self.last == Some(*digest) {
            Written::Yes
        } else {
            Written::Unknown
        }
    }

    /// The people, their roles, and when each was last confirmed. For admins, also for one who has to confirm the list; the
    /// person's own entry is in [`Self::who`].
    pub fn people(&mut self, token: &[u8; 32], v: Visitor, time: Time) -> Result<impl Iterator<Item = (u64, Role, u64)> + '_, No> {
        self.looks(token, v, time, PEOPLE)?;
        Ok(self.log.users().map(|(user, role)| (user, role, self.log.confirmed(user).unwrap_or(0))))
    }

    /// Since when nobody has confirmed the list for everybody in it, for who is an admin for good, and nothing for others. A role
    /// ends [`heqk_idlog::REVIEW_SECS`] after that. Asking is no attempt at anything, so every page can.
    pub fn confirmed(&mut self, token: &[u8; 32], v: Visitor, time: Time) -> Result<Option<u64>, No> {
        let user = self.session(token, v, time)?.0.user;
        let admin = self.log.users().any(|u| u == (user, Role::Admin));
        Ok(self.log.users().filter_map(|(u, _)| self.log.confirmed(u)).min().filter(|_| admin))
    }

    /// Somebody has asked for a new owner key without the old one. For everybody who is in: show it on every page, with who, when
    /// and until when it can be stopped.
    pub fn owner_asked(&mut self, token: &[u8; 32], v: Visitor, time: Time) -> Result<Option<OwnerAsked>, No> {
        self.session(token, v, time)?;
        Ok(time.clock.and_then(|now| self.log.owner_asked(now)))
    }

    /// The passkeys of this person, and whether this session came with each: one's own, or anybody's for who may see the list of
    /// [`people`](Self::people). A change that is still being written is not in it. Whoever is only invited has none.
    pub fn keys(&mut self, token: &[u8; 32], v: Visitor, person: Option<u64>, time: Time) -> Result<impl Iterator<Item = (Passkey<'_>, bool)> + '_, No> {
        let (own, role) = self.session(token, v, time)?;
        let person = person.unwrap_or(own.user);
        if person != own.user && !self.sees(&own, role) {
            self.not_permitted(own.user, PEOPLE, v, time);
            return Err(No::NotAllowed);
        }
        Ok(self.log.passkeys(person).map(move |k| (k, own.by(k.id))))
    }

    // ------------------------------------------------------------ the record of who did what

    /// The request for a page of the record, for an admin: the entries from this number on. The caller sends it and opens each
    /// one with [`Host::recorded`]. Their numbers must follow each other.
    pub fn ask_record(&mut self, token: &[u8; 32], v: Visitor, from: u64, time: Time, out: &mut [u8]) -> Result<usize, No> {
        self.admin(token, v, time, RECORD)?;
        Request::Logged { tenant: self.tenant, from }.encode(out).ok_or(No::Refused(Why::Space.into()))
    }

    /// Open one item of that page. `None`: this customer's device did not write it.
    pub fn recorded<'b>(&self, item: &[u8], out: &'b mut [u8; record::MAX_PLAIN]) -> Option<record::Entry<'b>> {
        let (number, sealed) = heqk_idstore::numbered(item)?;
        let n = self.key.as_ref()?.open(Kind::Entry, &self.tenant, number, sealed, out)?;
        record::Entry::read(number, out.get(..n)?)
    }

    // ------------------------------------------------------------ names, which are not part of the chain

    /// The request that keeps this person's own name. The caller sends it and judges the answer.
    pub fn set_name(&mut self, token: &[u8; 32], v: Visitor, name: &[u8], time: Time, out: &mut [u8]) -> Result<usize, No> {
        let person = self.session(token, v, time)?.0.user;
        let space = No::Refused(Why::Space.into());
        let mut sealed = [0; MAX_NAME];
        let n = self.key.as_ref().and_then(|k| k.seal(Kind::Name, &self.tenant, person, name, &mut sealed)).ok_or(space)?;
        let name = sealed.get(..n).ok_or(space)?;
        let n = Request::SetName { tenant: self.tenant, person, name }.encode(out).ok_or(space)?;
        self.tell(Event::Named(person));
        Ok(n)
    }

    /// The request that deletes a name, by an admin.
    pub fn drop_name(&mut self, token: &[u8; 32], v: Visitor, person: u64, time: Time, out: &mut [u8]) -> Result<usize, No> {
        let by = self.admin(token, v, time, NAMES)?.user;
        let n = Request::DropName { tenant: self.tenant, person }.encode(out).ok_or(No::Refused(Why::Space.into()))?;
        self.tell(Event::NameDropped { by, whom: person });
        Ok(n)
    }

    /// The request for the names from this person on, by an admin, also by one who has to confirm the list.
    pub fn ask_names(&mut self, token: &[u8; 32], v: Visitor, from: u64, time: Time, out: &mut [u8]) -> Result<usize, No> {
        self.looks(token, v, time, NAMES)?;
        Request::Names { tenant: self.tenant, from }.encode(out).ok_or(No::Refused(Why::Space.into()))
    }

    /// Open an entry of the store's answer (`heqk_idstore::Page`): whose name it is, and its length in `out`. `None`: it is
    /// not a name of this customer.
    pub fn name(&self, entry: &[u8], out: &mut [u8]) -> Option<(u64, usize)> {
        let (person, sealed) = heqk_idstore::named(entry)?;
        Some((person, self.key.as_ref()?.open(Kind::Name, &self.tenant, person, sealed, out)?))
    }
}
