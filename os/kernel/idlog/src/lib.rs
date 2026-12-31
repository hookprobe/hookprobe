// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Who belongs to a customer, with which keys, in which role (ADR 0092 D3, D5, D9).
//!
//! The answer is not a table somebody could edit. It is a chain of changes, and [`Log`] is what remains after checking
//! them one by one. Each change names the customer, its own number and the digest of the change before it, and is
//! signed: by a touch of the admin's passkey (the challenge is the digest of the change), by the invitation and the new
//! key when a person enrols, or by the customer's owner key. The database keeps the records and decides nothing.
//!
//! Rules that hold after every change:
//! * only a permanent admin or the owner key gives anything: an invitation, a role, a loan, a recovery. Somebody who was
//!   lent the admin role can only take away, and not from admins. Otherwise they could invite a second self and keep it;
//! * the admin role takes two: the admin who gives it and a second one, or the owner key. That covers inviting an admin,
//!   making or lending one, and recovering one, because whoever holds a recovery holds the account. It also covers
//!   recovering somebody who was an admin in the last 90 days: otherwise one admin could take the role away, recover the
//!   account for themselves, and ask for the role back;
//! * the admin role is given only to somebody who has enrolled, never to an open invitation;
//! * so nobody raises their own role, not even through another person's number;
//! * any passkey does, also for an admin, so that people start with the phone or computer they have. After
//!   [`Op::HardwareOnly`], for customers who want more or have others under them, an admin has only keys that cannot be
//!   synced (as far as the key says so, see `heqk_passkey`), and nothing takes that back;
//! * people cannot remove the last admin; the owner key can;
//! * the owner key is replaced ([`Op::NewOwner`]) by itself, the new key and a permanent admin's touch together. So a
//!   copy of it is not enough to shut its owner out in one step, and nobody is left with a key that nobody holds. Whoever
//!   has a copy can still recover an admin with it first: replace it as soon as it may be known;
//! * a LOST owner key is replaced by a permanent admin alone, but slowly: [`Op::AskOwner`], which takes a second admin where
//!   there is one, then [`OWNER_WAIT_SECS`], then [`Op::NewOwner`] with the new key and an admin's touch. Until then every
//!   permanent admin can stop it ([`Op::KeepOwner`]), and **anything the old key signs stops it**. It ends, and cannot
//!   begin for so long, when an admin is taken away or somebody else takes a passkey from one. Otherwise one admin could silence
//!   the others and then go on alone. Not after [`Op::HardwareOnly`].
//!   A thief with an admin's passkey whom nobody notices for that long can keep the account this way;
//! * a person has at most [`MAX_KEYS_EACH`] passkeys and changes their own at most [`OWN_CHANGES`] times a day. Every
//!   change makes the ones that wait void, so without a limit a viewer could keep others from ever changing anything. For the
//!   same reason an admin makes at most [`CHANGES`] others a day. Not counted is what takes something away and cannot be done
//!   again without a counted one: stopping a new owner key, removing a person, lowering a role;
//! * an invitation ends with the right of whoever made it: when an admin is removed, recovered or lowered, and when the owner
//!   key is replaced. Otherwise somebody who had it for an hour would leave a way in behind;
//! * every 90 days an admin confirms who has which role ([`Op::Review`]). Whoever was not confirmed has no role any more
//!   until an admin gives it again or confirms the list. An admin who was not confirmed can look and confirm, nothing else,
//!   so a customer who forgot is not locked out;
//! * a person's number is the number of the change that invited them, so it is never used twice.
//!
//! What the CALLER must do, because this crate cannot:
//! * always begin with the customer's FIRST owner key, also after it was replaced: the chain says which one counts now
//!   ([`Log::owner`]);
//! * [`Log::accept`] a new record before it is written;
//! * keep the [`Memory`] outside the database: [`Log::announce`] a change and store the memory, write the record, then
//!   [`Log::apply`] it and store the memory again. When loading, [`Log::remember`] comes first. That is what tells the
//!   real chain from an older copy, from one that ends differently, and from one that somebody made longer with a
//!   back-dated change. Keep the announced record with the memory. If the store has everything but this record, write the
//!   same one again, also after a restart, and never another one: a slow store may still write the first, and a chain with
//!   the other one in its place has ended;
//! * set `time` from its own clock when it writes a change, and only when that clock is set and a second source agrees: after
//!   a change from the future only the owner key can write until that day. A clock that is wrong by more than [`QUIET_SECS`]
//!   writes nothing without the owner key. Pass the present time to [`Log::role`];
//! * give every accepted sign-in's counter to [`Log::seen`], keep it, and give it again after loading;
//! * have the invited person make a fresh Ed25519 key for every invitation, and take only its public half. Whoever holds
//!   the secret becomes that person. When the role is admin, the second admin compares the key with that person;
//! * show the second admin who opened the account of the person who is to become admin, and when ([`Log::opened`]);
//! * refuse a credential id that another customer already uses;
//! * show an admin the whole list ([`Log::users`]) before asking for the touch of a review, and remind them in time
//!   ([`Log::confirmed`]);
//! * report [`Refused::CopiedKey`] as an event of its own;
//! * raise an event for every change; one signed by the owner key, and one that takes the admin role or an admin away,
//!   always raises an alert. One admin can still take the role from all the others.
//!
//! What this does not protect against: a sign-in server that is itself taken over. A passkey shows no text, so such a
//! server could present a change as a sign-in and obtain the touch.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

mod wire;

pub use wire::{decode, encode, record, split, MAX_CHANGE, MAX_RECORD};

use heqk_passkey::{verify_sign_in, Credential, Expect, MAX_CREDENTIAL_ID};
use sha2::{Digest, Sha256};

/// A higher role is lent for at most four hours (ADR 0092 D5).
pub const MAX_LEND_SECS: u64 = 4 * 3600;
/// An invitation is good for at most seven days.
pub const MAX_INVITE_SECS: u64 = 7 * 24 * 3600;
/// Roles are confirmed at least this often: 90 days.
pub const REVIEW_SECS: u64 = 90 * 24 * 3600;
/// After this long without a change only the owner key makes the next one, and so confirms the time. Otherwise a wrong clock,
/// once, could put the chain years ahead. Twice the time of a review, so that an admin who is late can still confirm the list.
pub const QUIET_SECS: u64 = 2 * REVIEW_SECS;
/// A new owner key without the old one: so long anybody can stop it, and so long before it nobody took anything from an admin.
pub const OWNER_WAIT_SECS: u64 = 30 * 24 * 3600;
/// After that it can be finished for so long.
pub const OWNER_FINISH_SECS: u64 = 14 * 24 * 3600;
/// Passkeys of one person.
pub const MAX_KEYS_EACH: usize = 5;
/// Changes of a person's own passkeys within [`OWN_SECS`].
pub const OWN_CHANGES: u8 = 6;
pub const OWN_SECS: u64 = 24 * 3600;
/// Other changes of one admin within [`OWN_SECS`].
pub const CHANGES: u8 = 60;
/// For so long whoever the owner key lets in again goes before everybody else ([`Log::let_in`]).
pub const LET_IN_SECS: u64 = 600;
/// The author number of the owner key.
pub const OWNER: u64 = 0;

/// The roles of ADR 0008 inside one customer. Each includes the ones before it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Role {
    Viewer = 1,
    Analyst = 2,
    Responder = 3,
    /// `tenant-admin`
    Admin = 4,
}

/// A passkey as the chain keeps it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Key<'a> {
    pub id: &'a [u8],
    pub public_key: [u8; 64],
    /// The key said that it cannot be synced to another device.
    pub device_bound: bool,
}

/// What a change does. `until` is in Unix seconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op<'a> {
    /// A new person. Their number is the number of this change.
    Invite { role: Role, key: [u8; 32], until: u64 },
    /// The invited person's first passkey. The author is that person.
    Enrol { key: Key<'a> },
    /// One more passkey for the author.
    AddKey { key: Key<'a> },
    RemoveKey { user: u64, id: &'a [u8] },
    SetRole { user: u64, role: Role },
    /// A higher role that ends by itself.
    Lend { user: u64, role: Role, until: u64 },
    /// All keys are lost: they stop working at once, and the person enrols again.
    Recover { user: u64, key: [u8; 32], until: u64 },
    RemoveUser { user: u64 },
    /// The author has looked at the list of people and roles and confirms it as the change before this one left it.
    Review,
    /// From now on an admin has only keys that cannot be synced, and nothing takes it back. It takes a second admin where there is one.
    HardwareOnly,
    /// This is the owner key from now on; the one before is worth nothing any more.
    NewOwner { key: [u8; 32] },
    /// The owner key is lost: this one shall take its place after [`OWNER_WAIT_SECS`].
    AskOwner { key: [u8; 32] },
    /// The owner key stays as it is: nothing is left of [`Op::AskOwner`].
    KeepOwner,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Change<'a> {
    pub tenant: [u8; 16],
    /// 1, 2, 3, and so on.
    pub number: u64,
    /// The digest of the change before; zeros for the first.
    pub previous: [u8; 32],
    pub time: u64,
    /// The person who signs, or [`OWNER`].
    pub author: u64,
    pub op: Op<'a>,
}

/// A touch of a passkey whose challenge was the digest of the change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Touch<'a> {
    pub credential_id: &'a [u8],
    pub client_data: &'a [u8],
    pub auth_data: &'a [u8],
    pub signature: &'a [u8],
}

/// Who stands behind a change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proof<'a> {
    /// The owner key's Ed25519 signature over the change.
    Owner([u8; 64]),
    Touch(Touch<'a>),
    /// Enrolling: the invitation key's signature over the change, and a touch of the new passkey. For [`Op::NewOwner`] by an
    /// admin: the new owner key's signature, and the admin's touch.
    Enrol([u8; 64], Touch<'a>),
    /// For [`Op::NewOwner`] by the owner key: the signatures of the present and of the new owner key, and a permanent admin's touch.
    NewOwner([u8; 64], [u8; 64], Touch<'a>),
    /// The author's touch and that of a second admin, both for the same change.
    Two(Touch<'a>, Touch<'a>),
}

/// The site the passkeys belong to. Passkeys do not move to another domain, so a chain has one site for life.
#[derive(Clone, Copy)]
pub struct Site<'a> {
    pub origin: &'a str,
    pub rp_id_hash: &'a [u8; 32],
}

/// A place in the chain: the number and digest of its last change.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Head {
    pub number: u64,
    pub digest: [u8; 32],
}

/// What must be kept outside the database.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Memory {
    /// The last change known to be in the chain.
    pub head: Head,
    /// The digest of a change that is being written. After a power cut it may be in the database or not.
    pub next: Option<[u8; 32]>,
}

/// Why a change was refused. The chain is as it was before.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// Not a record of this version, byte for byte.
    Malformed,
    /// Written for another customer.
    Tenant,
    /// Not the next change: one is missing, repeated, moved or replaced.
    Order,
    /// Not the chain that the caller remembers.
    OtherChain,
    /// Longer than the chain the caller remembers, by a change nobody announced.
    Unannounced,
    /// Earlier than the change before it. Only the owner key may do that, to repair a chain written with a wrong clock.
    Time,
    /// More than [`QUIET_SECS`] later than the change before it: the clock may be wrong. The owner key can go on.
    Ahead,
    /// The person or the key does not exist (any more).
    Unknown,
    /// The author may not do this.
    NotAllowed,
    /// It would leave the customer without an admin.
    LastAdmin,
    /// It would leave a person without a key; remove or recover the person instead.
    LastKey,
    /// After [`Op::HardwareOnly`] an admin needs keys that cannot be synced. For that change itself: an admin still has another
    /// key, or no admin has a key yet.
    NeedsHardwareKey,
    /// Only somebody who has enrolled can become admin. For [`Op::NewOwner`]: there is no admin who can approve it.
    NotEnrolled,
    /// This person has changed too much today: their own passkeys, or as an admin anything else.
    TooOften,
    /// The end is not after the change, or too far away. For a new owner key without the old one: not yet, or too late.
    Until,
    /// The invitation has run out.
    Expired,
    /// The credential id is already in use.
    Duplicate,
    /// No room for one more person or key.
    Full,
    /// The author has proven it, but the admin role takes a second admin as well.
    SecondPerson,
    /// There is no second admin: only the owner key can do this.
    OwnerKey,
    /// The proof does not fit the change.
    Proof,
    /// The signature is good, but the passkey's counter or kind is not what it was: it may have been copied.
    CopiedKey,
}

#[derive(Clone, Copy)]
struct User {
    number: u64,
    role: Role,
    lent: Option<(Role, u64)>,
    invite: Option<([u8; 32], u64)>,
    /// They have had a passkey, so there is somebody behind it.
    came: bool,
    /// When an admin last gave or confirmed this person's role.
    confirmed: u64,
    /// Who last invited or recovered this person, and when.
    opened: (u64, u64),
    /// When the admin role was last taken from this person.
    was_admin: Option<u64>,
    /// Changes of their own passkeys: since when, and how many.
    own: (u64, u8),
    /// The same for what counts towards [`CHANGES`].
    others: (u64, u8),
}

/// The touches of a change that was checked and is not in the chain yet. Their owner may use the same passkey meanwhile,
/// and its counter goes on; these touches are still good, for this change only.
#[derive(Clone, Copy)]
struct Held {
    digest: [u8; 32],
    touches: [Option<([u8; 32], u32)>; 2],
}

#[derive(Clone, Copy)]
struct Stored {
    user: u64,
    len: usize,
    id: [u8; MAX_CREDENTIAL_ID],
    public_key: [u8; 64],
    device_bound: bool,
    counter: u32,
    added: u64,
}

/// A passkey as its owner sees it in a list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Passkey<'a> {
    pub id: &'a [u8],
    /// When the person added it, in seconds since 1970.
    pub added: u64,
    /// It says that it cannot be copied to another device.
    pub device_bound: bool,
}

/// Somebody has asked for a new owner key without the old one. Show it to everybody.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OwnerAsked {
    pub key: [u8; 32],
    /// The admin who asked.
    pub by: u64,
    pub time: u64,
}

impl Stored {
    fn id(&self) -> &[u8] {
        self.id.get(..self.len).unwrap_or(&[])
    }

    fn credential(&self) -> Credential<'_> {
        Credential { id: self.id(), public_key: self.public_key, backup_eligible: !self.device_bound, counter: self.counter }
    }
}

/// The passkeys that were touched, and their counters.
type Counted<'a> = [Option<(&'a [u8], u32)>; 2];

struct Examined<'a> {
    change: Change<'a>,
    digest: [u8; 32],
    counted: Counted<'a>,
}

/// One customer after all changes so far, with room for `USERS` people and `KEYS` passkeys.
#[derive(Clone)]
pub struct Log<const USERS: usize, const KEYS: usize> {
    tenant: [u8; 16],
    /// The one that counts now.
    owner: [u8; 32],
    head: Head,
    memory: Memory,
    time: u64,
    hardware_only: bool,
    asked: Option<OwnerAsked>,
    /// When somebody last stopped being an admin, or lost a passkey as one to somebody else.
    admin_lost: Option<u64>,
    users: [Option<User>; USERS],
    keys: [Option<Stored>; KEYS],
    held: Option<Held>,
}

impl<const USERS: usize, const KEYS: usize> Log<USERS, KEYS> {
    /// An empty chain. `owner` is the customer's first Ed25519 owner key and comes from outside the database.
    pub const fn new(tenant: [u8; 16], owner: [u8; 32]) -> Self {
        let start = Head { number: 0, digest: [0; 32] };
        Log { tenant, owner, head: start, memory: Memory { head: start, next: None }, time: 0, hardware_only: false, asked: None, admin_lost: None, users: [const { None }; USERS], keys: [const { None }; KEYS], held: None }
    }

    /// Say whose it is, for a log that lives in a static. Only before anything was read; `false`: too late.
    pub fn start(&mut self, tenant: [u8; 16], owner: [u8; 32]) -> bool {
        let unread = self.head.number == 0;
        if unread {
            (self.tenant, self.owner) = (tenant, owner);
        }
        unread
    }

    /// Say what was kept outside the database. Call it before the first [`apply`](Self::apply).
    pub fn remember(&mut self, memory: Memory) {
        self.memory = memory;
    }

    /// A change with these bytes comes next. Store the returned memory before the record is written.
    pub fn announce(&mut self, change: &[u8]) -> Memory {
        self.memory.next = Some(Sha256::digest(change).into());
        self.memory
    }

    /// What to keep now.
    pub fn memory(&self) -> Memory {
        self.memory
    }

    /// The chain has reached the place the caller remembers. Until then nobody may sign in with it.
    pub fn is_current(&self) -> bool {
        self.head.number >= self.memory.head.number
    }

    pub fn tenant(&self) -> &[u8; 16] {
        &self.tenant
    }

    /// The owner key that counts now. `None`: the chain is not current, so it may be another one.
    pub fn owner(&self) -> Option<&[u8; 32]> {
        self.is_current().then_some(&self.owner)
    }

    /// Whom the owner key lets in again when nobody else can get in: of the permanent admins the one who joined first. That
    /// is the first person until somebody removes them, so whoever opened an account can leave it. The place of an admin who
    /// never came is only taken when there is nobody else.
    pub fn way_back(&self) -> Option<u64> {
        let admins = self.users.iter().flatten().filter(|u| u.role == Role::Admin);
        admins.min_by_key(|u| (!u.came, u.number)).map(|u| u.number).filter(|_| self.is_current())
    }

    /// Does an admin need keys that cannot be synced ([`Op::HardwareOnly`])? Nothing takes that back. `None`: the chain is not
    /// current, so that change may still come.
    pub fn hardware_only(&self) -> Option<bool> {
        self.is_current().then_some(self.hardware_only)
    }

    /// Somebody whom the owner key has just recovered and who is not in yet. Nobody else's change goes first, or an admin who is to
    /// be stopped could make each of their attempts void.
    pub fn let_in(&self, now: u64) -> Option<u64> {
        let back = |u: &&User| u.came && u.invite.is_some() && u.opened.0 == OWNER && now.saturating_sub(u.opened.1) < LET_IN_SECS;
        self.users.iter().flatten().find(back).map(|u| u.number)
    }

    /// A new owner key that waits, or that may be finished now.
    pub fn owner_asked(&self, now: u64) -> Option<OwnerAsked> {
        self.asked.filter(|a| now.saturating_sub(a.time) < OWNER_WAIT_SECS.saturating_add(OWNER_FINISH_SECS))
    }

    pub fn head(&self) -> Head {
        self.head
    }

    /// The time in the last change.
    pub fn last(&self) -> u64 {
        self.time
    }

    /// Has the owner key signed this? For what the owner says besides changes. It must begin with eight bytes that nothing else
    /// the key signs begins with; a change begins with `HQIDCHG1`.
    pub fn owner_signed(&self, text: &[u8], signature: &[u8; 64]) -> bool {
        signed(&self.owner, text, signature).is_ok()
    }

    /// The role a person has now. `None`: unknown, removed, not enrolled, not confirmed for too long, or the chain is not
    /// current.
    pub fn role(&self, user: u64, now: u64) -> Option<Role> {
        if !self.is_current() {
            return None;
        }
        self.keys_of(user).next()?;
        self.user(user).and_then(|u| u.role_at(now))
    }

    /// Whose passkey this is, and what to check a sign-in with. `None`: unknown, or the chain is not current.
    pub fn credential(&self, id: &[u8]) -> Option<(u64, Credential<'_>)> {
        self.find(id).filter(|_| self.is_current())
    }

    /// This passkey has counted this far. Call it in the same step as the check of the sign-in.
    pub fn seen(&mut self, id: &[u8], counter: u32) {
        for k in self.keys.iter_mut().flatten().filter(|k| k.id() == id) {
            k.counter = k.counter.max(counter);
        }
    }

    fn find(&self, id: &[u8]) -> Option<(u64, Credential<'_>)> {
        self.keys.iter().flatten().find(|k| k.id() == id).map(|k| (k.user, k.credential()))
    }

    /// People as far as the chain has been read, invited ones included. For showing, not for deciding.
    pub fn users(&self) -> impl Iterator<Item = (u64, Role)> + '_ {
        self.users.iter().flatten().map(|u| (u.number, u.role))
    }

    /// When a person's role was last given or confirmed. It ends [`REVIEW_SECS`] later.
    pub fn confirmed(&self, user: u64) -> Option<u64> {
        self.user(user).map(|u| u.confirmed)
    }

    /// Who last invited or recovered this person ([`OWNER`]: the owner key), and when. Whoever that was may hold the
    /// account, so show it to the second admin before this person becomes one.
    pub fn opened(&self, user: u64) -> Option<(u64, u64)> {
        self.user(user).map(|u| u.opened)
    }

    /// Does this person have an invitation or a recovery that can still be used?
    pub fn invited(&self, user: u64, now: u64) -> bool {
        self.is_current() && self.user(user).and_then(|u| u.invite).is_some_and(|(_, until)| now <= until)
    }

    /// The ids of a person's passkeys, as far as the chain has been read.
    pub fn keys(&self, user: u64) -> impl Iterator<Item = &[u8]> {
        self.keys_of(user).map(Stored::id)
    }

    /// The same with what a page shows about each of them.
    pub fn passkeys(&self, user: u64) -> impl Iterator<Item = Passkey<'_>> {
        self.keys_of(user).map(|k| Passkey { id: k.id(), added: k.added, device_bound: k.device_bound })
    }

    /// Would this be a permitted next change, once somebody proves it? Ask before asking a person to touch their key.
    pub fn may(&self, change: &Change) -> Result<(), Refused> {
        if change.tenant != self.tenant {
            return Err(Refused::Tenant);
        }
        if self.head.number.checked_add(1) != Some(change.number) || change.previous != self.head.digest {
            return Err(Refused::Order);
        }
        if change.time < self.time && change.author != OWNER {
            return Err(Refused::Time);
        }
        if change.time.saturating_sub(self.time) > QUIET_SECS && change.author != OWNER {
            return Err(Refused::Ahead);
        }
        self.allowed(change)?;
        self.others_change(change)?;
        if self.takes_two(change) && !self.users.iter().flatten().any(|u| self.second(change.author, u.number, change.time)) {
            return Err(Refused::OwnerKey);
        }
        Ok(())
    }

    /// Does this change take a second admin, besides its author?
    pub fn takes_two(&self, c: &Change) -> bool {
        let admin = |user: u64| self.user(user).is_some_and(|u| u.role == Role::Admin);
        c.author != OWNER
            && match c.op {
                Op::Invite { role, .. } => role == Role::Admin,
                Op::SetRole { user, role } => role == Role::Admin && !admin(user),
                Op::Lend { role, .. } => role == Role::Admin,
                Op::Recover { user, .. } => admin(user) || self.user(user).and_then(|u| u.was_admin).is_some_and(|t| c.time.saturating_sub(t) < REVIEW_SECS),
                // Only where there is one: somebody alone has to come back too. One who has to confirm the list first counts, or
                // an admin would only have to wait for that; a review by either of them lets both sign again.
                Op::AskOwner { .. } | Op::HardwareOnly => self.users.iter().flatten().any(|u| u.number != c.author && self.active_admin(u.number)),
                _ => false,
            }
    }

    /// May this person be the second one for a change of `author`? A permanent admin who can sign in and is confirmed, and
    /// not the author.
    pub fn second(&self, author: u64, user: u64, now: u64) -> bool {
        user != author && self.active_admin(user) && self.user(user).is_some_and(|u| !u.overdue(now))
    }

    /// Everything [`apply`](Self::apply) checks, except that the change was announced. A record that passes will be
    /// taken over.
    pub fn check<'a>(&self, record: &'a [u8], site: &Site) -> Result<Change<'a>, Refused> {
        self.examine(record, site, false).map(|e| e.change)
    }

    /// [`check`](Self::check), and remember the touches: they stay good for this change while their owner goes on using
    /// the same passkey, and an older copy of it is noticed from now on. **Call it before a new record is written:** the
    /// store never deletes, so a record that heqk refuses afterwards would end the customer's chain for good. Also for
    /// [`Refused::SecondPerson`], where the first touch is good and waits.
    pub fn accept<'a>(&mut self, record: &'a [u8], site: &Site) -> Result<Change<'a>, Refused> {
        let r = self.check(record, site);
        if let (Ok(_) | Err(Refused::SecondPerson), Some((raw, proof))) = (r, wire::split(record)) {
            let touches = match proof {
                Proof::Enrol(..) if matches!(r, Ok(Change { op: Op::Enrol { .. }, .. })) => [None; 2], // a passkey that is not in the chain yet
                Proof::Touch(t) | Proof::NewOwner(_, _, t) | Proof::Enrol(_, t) => [Some(t), None],
                Proof::Two(a, b) => [Some(a), Some(b)],
                Proof::Owner(_) => [None; 2],
            };
            let touches = touches.map(|t| t.and_then(|t| Some((t.credential_id, counter(&t)?))));
            for (id, counter) in touches.iter().flatten() {
                self.seen(id, *counter);
            }
            self.held = Some(Held { digest: Sha256::digest(raw).into(), touches: touches.map(|t| t.map(|(id, n)| (Sha256::digest(id).into(), n))) });
        }
        r
    }

    /// Was exactly this touch accepted for exactly this change?
    fn holds(&self, digest: &[u8; 32], t: &Touch) -> bool {
        let this = counter(t).map(|n| (Sha256::digest(t.credential_id).into(), n));
        this.is_some() && self.held.is_some_and(|h| h.digest == *digest && h.touches.contains(&this))
    }

    /// Check the next record and take it over. Refused: nothing has changed.
    pub fn apply<'a>(&mut self, record: &'a [u8], site: &Site) -> Result<Change<'a>, Refused> {
        let Examined { change, digest, counted } = self.examine(record, site, true)?;
        self.take_over(&change)?;
        // the old key is there after all
        self.asked = self.asked.filter(|_| change.author != OWNER && !self.hardware_only);
        for (id, counter) in counted.into_iter().flatten() {
            self.seen(id, counter);
        }
        self.end_the_impossible(change.time);
        self.head = Head { number: change.number, digest };
        if change.number > self.memory.head.number {
            self.memory = Memory { head: self.head, next: None };
        }
        self.time = change.time;
        Ok(change)
    }

    fn examine<'a>(&self, record: &'a [u8], site: &Site, announced: bool) -> Result<Examined<'a>, Refused> {
        let (raw, proof) = wire::split(record).ok_or(Refused::Malformed)?;
        let change = decode(raw).ok_or(Refused::Malformed)?;
        let digest: [u8; 32] = Sha256::digest(raw).into();
        let known = self.memory.head;
        // Only for a record in its place: another place is `Order`, below.
        if self.head.number.checked_add(1) == Some(change.number) && change.tenant == self.tenant && change.previous == self.head.digest {
            if change.number == known.number && digest != known.digest {
                return Err(Refused::OtherChain);
            }
            if announced && change.number > known.number && self.memory.next != Some(digest) {
                return Err(Refused::Unannounced);
            }
        }
        self.may(&change)?;
        let counted = self.proven(&change, raw, &digest, &proof, site)?;
        Ok(Examined { change, digest, counted })
    }

    fn user(&self, number: u64) -> Option<&User> {
        self.users.iter().flatten().find(|u| u.number == number)
    }

    fn keys_of(&self, user: u64) -> impl Iterator<Item = &Stored> {
        self.keys.iter().flatten().filter(move |k| k.user == user)
    }

    fn known(&self, user: u64) -> Result<&User, Refused> {
        self.user(user).ok_or(Refused::Unknown)
    }

    /// May this author do this to this person?
    fn allowed(&self, c: &Change) -> Result<(), Refused> {
        let owner = c.author == OWNER;
        let need = |yes: bool| if yes { Ok(()) } else { Err(Refused::NotAllowed) };
        let (own_role, now_role) = if owner {
            (Role::Admin, Role::Admin)
        } else {
            let u = self.known(c.author)?;
            // An unconfirmed person can do nothing, an unconfirmed admin only this one thing.
            need(!u.overdue(c.time) || c.op == Op::Review)?;
            (u.role, u.role_at(c.time).unwrap_or(Role::Viewer))
        };
        // Whoever was lent the admin role takes away only, and only from people who are not admins.
        let gives = need(own_role == Role::Admin);
        let takes = |from: &User| need(now_role == Role::Admin && (from.role != Role::Admin || own_role == Role::Admin));
        let within = |until: u64, most: u64| match until.checked_sub(c.time) {
            Some(1..) if until.saturating_sub(c.time) <= most => Ok(()),
            _ => Err(Refused::Until),
        };
        match c.op {
            Op::Invite { until, .. } => {
                gives?;
                within(until, MAX_INVITE_SECS)?;
                room(self.users.iter().any(Option::is_none))
            }
            Op::Enrol { key } => {
                let (_, until) = self.user(c.author).and_then(|u| u.invite).ok_or(Refused::NotAllowed)?;
                if c.time > until {
                    return Err(Refused::Expired);
                }
                self.new_key(c, &key)
            }
            Op::AddKey { key } => {
                if owner {
                    return Err(Refused::NotAllowed); // the owner key recovers a person, it does not slip a key in
                }
                self.own_change(c)?;
                self.new_key(c, &key)?;
                // whoever is invited, or recovered, finds a place
                let waiting = self.users.iter().flatten().filter(|u| self.keys_of(u.number).next().is_none()).count();
                room(self.keys.iter().filter(|k| k.is_none()).count() > waiting)
            }
            Op::RemoveKey { user, id } => {
                let target = self.known(user)?;
                if user != c.author {
                    takes(target)?;
                } else {
                    self.own_change(c)?;
                }
                if !self.keys_of(user).any(|k| k.id() == id) {
                    return Err(Refused::Unknown);
                }
                if self.keys_of(user).nth(1).is_none() {
                    return Err(Refused::LastKey);
                }
                Ok(())
            }
            Op::SetRole { user, role } => {
                self.known(user)?;
                gives?;
                self.hardware_keys(user, role)?;
                if role == Role::Admin { Ok(()) } else { self.other_admin(c, user) }
            }
            Op::Lend { user, role, until } => {
                let target = self.known(user)?;
                gives?;
                // nothing is higher than an admin, so this refuses the author too
                if role <= target.role {
                    return Err(Refused::NotAllowed);
                }
                self.hardware_keys(user, role)?;
                within(until, MAX_LEND_SECS)
            }
            Op::Recover { user, until, .. } => {
                self.known(user)?;
                gives?;
                if user == c.author {
                    return Err(Refused::NotAllowed);
                }
                // no question about the last admin: whoever may do this to an admin is another one
                within(until, MAX_INVITE_SECS)
            }
            Op::RemoveUser { user } => {
                let target = self.known(user)?;
                takes(target)?;
                self.other_admin(c, user)
            }
            // The owner key does not: whoever signs on a machine apart from the service does not see the list.
            Op::Review => need(!owner).and(gives),
            Op::HardwareOnly => {
                gives?;
                need(!self.hardware_only)?;
                // Somebody must be there who can go on, otherwise the first admin might find out too late.
                if !self.users.iter().flatten().any(|u| self.active_admin(u.number)) {
                    return Err(Refused::NeedsHardwareKey);
                }
                // also one who was lent the role, or who has to confirm the list first
                if self.users.iter().flatten().any(|u| u.is_admin(c.time) && self.syncs(u.number)) {
                    return Err(Refused::NeedsHardwareKey);
                }
                Ok(())
            }
            Op::AskOwner { key } => {
                gives?;
                need(!owner && !self.hardware_only && key != self.owner && self.owner_asked(c.time).is_none())?;
                if self.admin_lost.is_some_and(|t| c.time.saturating_sub(t) < OWNER_WAIT_SECS) { Err(Refused::Until) } else { Ok(()) }
            }
            Op::KeepOwner => gives.and(need(self.owner_asked(c.time).is_some())),
            Op::NewOwner { key } if !owner => {
                gives?;
                let asked = self.asked.filter(|a| a.key == key).ok_or(Refused::NotAllowed)?;
                let waited = c.time.saturating_sub(asked.time) >= OWNER_WAIT_SECS;
                if waited && self.owner_asked(c.time).is_some() { Ok(()) } else { Err(Refused::Until) }
            }
            Op::NewOwner { key } => {
                need(key != self.owner)?;
                let one = self.users.iter().flatten().any(|u| self.second(OWNER, u.number, c.time));
                if one { Ok(()) } else { Err(Refused::NotEnrolled) }
            }
        }
    }

    /// How often this person has changed their own passkeys, this time included.
    fn own_change(&self, c: &Change) -> Result<(u64, u8), Refused> {
        once_more(self.known(c.author)?.own, c.time, OWN_CHANGES)
    }

    /// How often this admin has changed something else, this time included. `None`: it does not count.
    fn others_change(&self, c: &Change) -> Result<Option<(u64, u8)>, Refused> {
        let free = match c.op {
            Op::Enrol { .. } | Op::AddKey { .. } | Op::KeepOwner | Op::RemoveUser { .. } => true,
            Op::RemoveKey { user, .. } => user == c.author,
            Op::SetRole { user, role } => self.user(user).is_some_and(|u| role < u.role),
            _ => false,
        };
        if free || c.author == OWNER { Ok(None) } else { once_more(self.known(c.author)?.others, c.time, CHANGES).map(Some) }
    }

    fn new_key(&self, c: &Change, key: &Key) -> Result<(), Refused> {
        let u = self.known(c.author)?;
        if !key.device_bound && self.hardware_only && u.is_admin(c.time) {
            return Err(Refused::NeedsHardwareKey);
        }
        if self.find(key.id).is_some() {
            return Err(Refused::Duplicate);
        }
        room(self.keys_of(c.author).count() < MAX_KEYS_EACH && self.keys.iter().any(Option::is_none))
    }

    fn hardware_keys(&self, user: u64, role: Role) -> Result<(), Refused> {
        if role == Role::Admin && self.keys_of(user).next().is_none() {
            return Err(Refused::NotEnrolled);
        }
        if role == Role::Admin && self.hardware_only && self.syncs(user) {
            return Err(Refused::NeedsHardwareKey);
        }
        Ok(())
    }

    /// Has this person a passkey that can be synced?
    fn syncs(&self, user: u64) -> bool {
        self.keys_of(user).any(|k| !k.device_bound)
    }

    /// If `user` is an admin who can sign in, another one must be left. The owner key may do without.
    fn other_admin(&self, c: &Change, user: u64) -> Result<(), Refused> {
        // One who has to confirm the list first counts: they can do that alone.
        let others = self.users.iter().flatten().any(|u| u.number != user && self.active_admin(u.number));
        if c.author != OWNER && self.active_admin(user) && !others {
            return Err(Refused::LastAdmin);
        }
        Ok(())
    }

    fn active_admin(&self, user: u64) -> bool {
        self.user(user).is_some_and(|u| u.role == Role::Admin) && self.keys_of(user).next().is_some()
    }

    /// Does the proof belong to this change and this author? Returns the passkeys that were touched and their counters.
    fn proven<'a>(&self, c: &Change, raw: &[u8], digest: &[u8; 32], proof: &Proof<'a>, site: &Site) -> Result<Counted<'a>, Refused> {
        let touched = |credential: &Credential, t: &Touch<'a>, device_bound: bool| {
            let expect = Expect { challenge: digest, origin: site.origin, rp_id_hash: site.rp_id_hash, user_verification: true, device_bound };
            verify_sign_in(credential, t.credential_id, t.client_data, t.auth_data, t.signature, &expect)
                .map(|s| Some((t.credential_id, s.counter)))
                .map_err(|e| match e {
                    heqk_passkey::Refused::Counter | heqk_passkey::Refused::CredentialChanged => Refused::CopiedKey,
                    _ => Refused::Proof,
                })
        };
        // Not asked for a hardware key here: where it is needed, an admin has no other kind (`hardware_keys`, `new_key`).
        // A key that is suddenly of another kind is refused either way.
        let by = |t: &Touch<'a>, who: &dyn Fn(u64) -> bool| {
            let (user, mut credential) = self.find(t.credential_id).ok_or(Refused::Proof)?;
            if self.holds(digest, t) {
                credential.counter = counter(t).unwrap_or(0).saturating_sub(1); // as it was when it was accepted
            }
            if who(user) { touched(&credential, t, false) } else { Err(Refused::Proof) }
        };
        match (proof, &c.op) {
            (Proof::Enrol(sig, touch), Op::Enrol { key }) => {
                let (invite, _) = self.user(c.author).and_then(|u| u.invite).ok_or(Refused::Proof)?;
                signed(&invite, raw, sig)?;
                let fresh = Credential { id: key.id, public_key: key.public_key, backup_eligible: !key.device_bound, counter: 0 };
                Ok([touched(&fresh, touch, key.device_bound)?, None])
            }
            (Proof::Enrol(new, touch), Op::NewOwner { key }) if c.author != OWNER => {
                signed(key, raw, new)?;
                Ok([by(touch, &|user| user == c.author)?, None])
            }
            (_, Op::Enrol { .. }) | (Proof::Enrol(..), _) => Err(Refused::Proof),
            (Proof::NewOwner(old, new, touch), Op::NewOwner { key }) if c.author == OWNER => {
                signed(&self.owner, raw, old)?;
                signed(key, raw, new)?;
                Ok([by(touch, &|user| self.second(OWNER, user, c.time))?, None])
            }
            (_, Op::NewOwner { .. }) | (Proof::NewOwner(..), _) => Err(Refused::Proof),
            (Proof::Owner(sig), _) if c.author == OWNER => signed(&self.owner, raw, sig).map(|()| [None; 2]),
            (Proof::Touch(first) | Proof::Two(first, _), _) => {
                let one = by(first, &|user| user == c.author)?;
                match (proof, self.takes_two(c)) {
                    (Proof::Two(_, second), true) => Ok([one, by(second, &|user| self.second(c.author, user, c.time))?]),
                    (Proof::Two(..), false) => Err(Refused::Proof),
                    (_, true) => Err(Refused::SecondPerson),
                    (_, false) => Ok([one, None]),
                }
            }
            (Proof::Owner(_), _) => Err(Refused::Proof),
        }
    }

    /// Everything has been checked; only a full table can still refuse, before anything is written.
    fn take_over(&mut self, c: &Change) -> Result<(), Refused> {
        let others = self.others_change(c)?;
        let admin = |user: u64| self.user(user).is_some_and(|u| u.role == Role::Admin);
        let lost = match c.op {
            Op::SetRole { user, role } => admin(user) && role != Role::Admin,
            Op::Recover { user, .. } | Op::RemoveUser { user } => admin(user),
            // the one that is left may be one that they lost long ago
            Op::RemoveKey { user, .. } => user != c.author && admin(user),
            _ => false,
        };
        if lost {
            // also what waits: whoever could have stopped it may be silent now
            (self.admin_lost, self.asked) = (Some(c.time), None);
        }
        // What somebody made does not outlive their right to make it.
        let over = match c.op {
            Op::SetRole { user, .. } | Op::Recover { user, .. } | Op::RemoveUser { user } if lost => Some(user),
            Op::NewOwner { .. } => Some(OWNER),
            _ => None,
        };
        for u in self.users.iter_mut().flatten().filter(|u| Some(u.opened.0) == over) {
            u.invite = None;
        }
        // Whoever finds a strange passkey among their own and removes it has not asked for a new owner key either.
        if matches!(c.op, Op::RemoveKey { user, .. } if self.asked.is_some_and(|a| a.by == user)) {
            self.asked = None;
        }
        match c.op {
            Op::Invite { role, key, until } => {
                let slot = self.users.iter_mut().find(|u| u.is_none()).ok_or(Refused::Full)?;
                *slot = Some(User { number: c.number, role, lent: None, invite: Some((key, until)), came: false, confirmed: c.time, opened: (c.author, c.time), was_admin: None, own: (0, 0), others: (0, 0) });
            }
            Op::Enrol { key } => {
                self.store(c.author, &key, c.time)?;
                self.edit(c.author, |u| (u.invite, u.came) = (None, true));
            }
            Op::AddKey { key } => {
                let own = self.own_change(c)?;
                self.store(c.author, &key, c.time)?;
                self.edit(c.author, |u| u.own = own);
            }
            Op::RemoveKey { user, id } => {
                if user == c.author {
                    let own = self.own_change(c)?;
                    self.edit(user, |u| u.own = own);
                }
                self.drop_keys(|k| k.user == user && k.id() == id);
            }
            Op::SetRole { user, role } => self.edit(user, |u| {
                if u.role == Role::Admin && role != Role::Admin {
                    u.was_admin = Some(c.time);
                }
                (u.role, u.lent, u.confirmed) = (role, None, c.time);
            }),
            Op::Lend { user, role, until } => self.edit(user, |u| u.lent = Some((role, until))),
            Op::Recover { user, key, until } => {
                self.drop_keys(|k| k.user == user);
                self.edit(user, |u| (u.lent, u.invite, u.confirmed, u.opened) = (None, Some((key, until)), c.time, (c.author, c.time)));
            }
            Op::RemoveUser { user } => {
                self.drop_keys(|k| k.user == user);
                for slot in self.users.iter_mut().filter(|s| s.is_some_and(|u| u.number == user)) {
                    *slot = None;
                }
            }
            Op::Review => self.users.iter_mut().flatten().for_each(|u| u.confirmed = c.time),
            Op::HardwareOnly => self.hardware_only = true,
            Op::NewOwner { key } => (self.owner, self.asked) = (key, None),
            Op::AskOwner { key } => self.asked = Some(OwnerAsked { key, by: c.author, time: c.time }),
            Op::KeepOwner => self.asked = None,
        }
        if let Some(n) = others {
            self.edit(c.author, |u| u.others = n);
        }
        Ok(())
    }

    /// After the owner key has set a wrong clock right: a loan or an invitation that ends later than any made now could
    /// would last for years, and so would a role confirmed in the future. When time moves forward there is none.
    fn end_the_impossible(&mut self, now: u64) {
        for u in self.users.iter_mut().flatten() {
            u.lent = u.lent.filter(|(_, until)| until.saturating_sub(now) <= MAX_LEND_SECS);
            u.confirmed = u.confirmed.min(now);
            u.was_admin = u.was_admin.map(|t| t.min(now));
            u.own.0 = u.own.0.min(now);
            u.others.0 = u.others.0.min(now);
            u.invite = u.invite.filter(|(_, until)| until.saturating_sub(now) <= MAX_INVITE_SECS);
        }
        self.keys.iter_mut().flatten().for_each(|k| k.added = k.added.min(now));
        self.admin_lost = self.admin_lost.map(|t| t.min(now));
    }

    fn store(&mut self, user: u64, key: &Key, added: u64) -> Result<(), Refused> {
        let slot = self.keys.iter_mut().find(|k| k.is_none()).ok_or(Refused::Full)?;
        let mut id = [0; MAX_CREDENTIAL_ID];
        id.get_mut(..key.id.len()).ok_or(Refused::Malformed)?.copy_from_slice(key.id);
        *slot = Some(Stored { user, len: key.id.len(), id, public_key: key.public_key, device_bound: key.device_bound, counter: 0, added });
        Ok(())
    }

    fn edit(&mut self, user: u64, f: impl Fn(&mut User)) {
        self.users.iter_mut().flatten().filter(|u| u.number == user).for_each(f);
    }

    fn drop_keys(&mut self, which: impl Fn(&Stored) -> bool) {
        for slot in self.keys.iter_mut().filter(|s| s.as_ref().is_some_and(&which)) {
            *slot = None;
        }
    }
}

impl User {
    fn role_at(&self, now: u64) -> Option<Role> {
        match self.lent {
            // an admin can still look, to confirm the list
            _ if self.overdue(now) => (self.role == Role::Admin).then_some(Role::Viewer),
            Some((role, until)) if now < until => Some(role), // always higher: a new role ends the loan
            _ => Some(self.role),
        }
    }

    /// Permanent, also one who has to confirm the list first, or lent.
    fn is_admin(&self, now: u64) -> bool {
        self.role == Role::Admin || self.role_at(now) == Some(Role::Admin)
    }

    fn overdue(&self, now: u64) -> bool {
        now.saturating_sub(self.confirmed) >= REVIEW_SECS
    }
}

/// The passkey's own count, which its signature covers. It stands behind the site's hash and the flags.
fn counter(t: &Touch) -> Option<u32> {
    t.auth_data.get(33..37)?.try_into().ok().map(u32::from_be_bytes)
}

/// Once more within [`OWN_SECS`]: since when, and how often by now.
fn once_more((since, n): (u64, u8), now: u64, most: u8) -> Result<(u64, u8), Refused> {
    if n == 0 || now.saturating_sub(since) >= OWN_SECS {
        Ok((now, 1))
    } else if n < most {
        Ok((since, n.saturating_add(1)))
    } else {
        Err(Refused::TooOften)
    }
}

fn room(yes: bool) -> Result<(), Refused> {
    if yes { Ok(()) } else { Err(Refused::Full) }
}

fn signed(key: &[u8; 32], raw: &[u8], sig: &[u8; 64]) -> Result<(), Refused> {
    ed25519_compact::PublicKey::new(*key).verify(raw, &ed25519_compact::Signature::new(*sig)).map_err(|_| Refused::Proof)
}
