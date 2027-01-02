// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The kernel <-> `el0-iam` ABI (ADR 0092 D1, bench feature `iamsrv`): one shared IO region, one command an excursion.
//! Shared by the server (`heqk-idsrv`) and the kernel (`iamhost.rs`), so the two cannot drift.
//!
//! All sign-in code (`heqk-idhost`) runs in the server. It has no network, disk, clock or random numbers: the kernel
//! gives the clock and fresh random bytes with a command, keeps the note, carries the store's requests, and keeps a line
//! of its own for each session. Numbers are little-endian; a variable part is a u16 length and its bytes.
//!
//! Every input begins with who asks and when (`Ask`), also for the commands that do not need it.

pub const BASE_QEMU: usize = 0xBC00_0000;
/// The block of `el0-stor` (arch feature `storwin`). Each server has an address space of its own, so the same address is
/// another page in each, and no new block is needed.
pub const BASE_CM5: usize = 0x1_4060_0000;
/// Code, constants, and a `.bss` with one customer (16 people, about 70 KiB).
pub const IMAGE_MAX: usize = 0x8_0000;
pub const STACK_OFF: usize = 0x9_0000;
/// `heqk-idhost` needs less than 16 KiB on x86-64. The page below the stack is not mapped.
pub const STACK_SIZE: usize = 0x1_0000;
pub const IO_OFF: usize = 0xB_0000;
pub const IO_SIZE: usize = 0x7000;
pub const WINDOW_END: usize = IO_OFF + IO_SIZE;
const _: () = assert!(BASE_CM5 + WINDOW_END <= BASE_CM5 + 0x20_0000 && IMAGE_MAX < STACK_OFF);

pub const H_MAGIC: usize = 0; // u32 "HQIA"
pub const H_CMD: usize = 4;
pub const H_IN_LEN: usize = 8;
pub const H_STATUS: usize = 12;
pub const H_OUT_LEN: usize = 16;
pub const H_ABI: usize = 20;
pub const MAGIC: u32 = u32::from_le_bytes(*b"HQIA");
pub const ABI: u32 = 1;

pub const IN_OFF: usize = 0x40;
/// A page of the store's answer (16 KiB) and what goes before it.
pub const IN_MAX: usize = OUT_OFF - IN_OFF;
pub const OUT_OFF: usize = 0x5000;
/// The longest note or request, and its head.
pub const OUT_MAX: usize = IO_SIZE - OUT_OFF;

pub const ST_OK: u32 = 0;
/// Refused. OUT = `No` (`NO_LEN`): for the record, never for the visitor.
pub const ST_NO: u32 = 1;
/// The input does not fit its format.
pub const ST_BAD_INPUT: u32 = 2;
pub const ST_BAD_CMD: u32 = 3;
/// `CMD_START` has not been done since the server was loaded or emptied.
pub const ST_NOT_STARTED: u32 = 4;
/// Written by the kernel before each call: whatever ends without another status counts as a crash.
pub const ST_PANIC: u32 = 0xFFFF_FFFF;

/// `tenant[16] owner[32] rp_id_hash[32] key[32] start:u8 random[32]` + origin + note. `start`: `START_*`.
pub const CMD_START: u32 = 1;
pub const START_FIRST: u8 = 0;
pub const START_KEPT: u8 = 1;
pub const START_NO_NOTE: u8 = 2;
/// Added to `start`: the record of who did what goes into the store as well, sealed (ADR 0092 D9). Then `CMD_NEED` also gives its
/// requests, a change counts as written only when it is on record, the kernel asks `CMD_EVENT` and `CMD_FLAW` once a second, and the
/// missed events of `CMD_HEALTH` are in the record and not in the answer.
pub const START_RECORDS: u8 = 0x80;
/// -> `what:u8 job:u64` + the bytes to keep or to send. `what`: `NEED_*`.
pub const CMD_NEED: u32 = 2;
pub const NEED_HEAD: usize = 9;
pub const NEED_NOTHING: u8 = 0;
pub const NEED_KEEP: u8 = 1;
pub const NEED_SEND: u8 = 2;
pub const NEED_TELL: u8 = 3;
/// `job:u64`
pub const CMD_KEPT: u32 = 3;
/// `job:u64 answered:u8` + the store's answer -> `more:u8` (1: the same call again; one change is checked in each)
pub const CMD_REPLIED: u32 = 4;
/// -> nothing, or one event (`EV_LEN`)
pub const CMD_EVENT: u32 = 5;
/// -> `health:u8 alarm:u8 number:u64 changes:u64 missed:[u32; 4]` (reads the counts of missed events, and clears them)
pub const CMD_HEALTH: u32 = 6;
pub const HEALTH_LEN: usize = 34;
/// `token[32]` -> `user:u64 role:u8`
pub const CMD_WHO: u32 = 7;
pub const WHO_LEN: usize = 9;
/// `random[32]` -> `challenge[32]`
pub const CMD_ASK_SIGN_IN: u32 = 8;
/// `token[32]` + a touch (credential id, client data, authenticator data, signature) -> as `CMD_WHO`. The token is the
/// kernel's own fresh number. It gives it to the browser only after the sign-in is on record.
pub const CMD_SIGN_IN: u32 = 9;
/// `token[32]`
pub const CMD_SIGN_OUT: u32 = 10;
/// `token[32]`: every session of this person
pub const CMD_SIGN_OUT_ALL: u32 = 11;
/// `invited:u64 random[32]` -> `challenge[32]`
pub const CMD_ASK_ENROL: u32 = 12;
/// client data + attestation object -> `challenge[32]`, the digest of the change to approve
pub const CMD_NEW_KEY: u32 = 13;
/// an operation -> `digest[32]`. Only for somebody who is at the device or has proven the owner key.
pub const CMD_OWNER_CHANGE: u32 = 14;
/// `token[32]` + an operation -> `digest[32]`
pub const CMD_ASK_CHANGE: u32 = 15;
/// -> the bytes of the change this visitor is asked to approve (nothing: there is none)
pub const CMD_ASKED: u32 = 16;
/// `kind:u8` and the proof (`PROOF_*`) -> `second:u8 digest[32]`. `second` 1: it waits for another admin, and the digest is zero.
pub const CMD_APPROVE: u32 = 17;
pub const PROOF_OWNER: u8 = 0; // signature[64]
pub const PROOF_TOUCH: u8 = 1; // a touch
pub const PROOF_ENROL: u8 = 2; // signature[64] + a touch; also of the new owner key, after `OP_ASK_OWNER`
pub const PROOF_NEW_OWNER: u8 = 3; // signature[64] of the present owner key, signature[64] of the new one + an admin's touch
pub const CMD_WITHDRAW: u32 = 18;
/// `digest[32]` -> `written:u8`: 0 not known, 1 not in the note yet, 2 it will be, 3 yes
pub const CMD_WRITTEN: u32 = 19;
/// -> the end of the chain for the owner key to sign (nothing: it is not asked for)
pub const CMD_THE_END: u32 = 20;
/// `signature[64]` -> `good:u8`
pub const CMD_RESUME: u32 = 21;
/// `token[32] random[32]` -> `challenge[32]`
pub const CMD_ASK_NEW_KEY: u32 = 22;
/// `user:u64 area:u8`: a role did not allow something elsewhere in the product
pub const CMD_NOT_PERMITTED: u32 = 23;
/// `token[32]` + the signature of the touch that approved one's own enrolment -> as `CMD_SIGN_IN`: signed in by that touch, once it
/// is written
pub const CMD_ENTER: u32 = 24;
/// -> the owner key that counts now, `key[32]` (nothing: not known yet). `CMD_START` always takes the first one.
pub const CMD_OWNER: u32 = 25;
/// `token[32] user:u64` (0: oneself; somebody else's only for who may ask `CMD_PEOPLE`) -> for each passkey `added:u64 flags:u8
/// len:u16 id`
pub const CMD_KEYS: u32 = 26;
/// This session came with it.
pub const KEY_HERE: u8 = 1;
/// It may be copied between devices.
pub const KEY_COPIES: u8 = 2;
/// `token[32]` -> for each person `user:u64 role:u8 confirmed:u64`, for an admin, also for one who has to confirm the list
pub const CMD_PEOPLE: u32 = 27;
/// `token[32]` -> `confirmed:u64`, since when nobody has confirmed the whole list, for an admin for good (nothing: for others)
pub const CMD_CONFIRMED: u32 = 28;
/// `token[32]` -> `by:u64 asked:u64 from:u64 until:u64 key[32]`: a new owner key without the old one, and when it can be finished
/// (nothing: nobody has asked for one). For everybody who is in.
pub const CMD_OWNER_ASKED: u32 = 29;
/// -> `user:u64`, the person whom the owner key alone may let in again (nothing: not known yet)
pub const CMD_WAY_BACK: u32 = 30;
/// `token[32]` -> the change that waits for a second admin, for an admin: `digest[32] by:u64 known:u8 opened_by:u64 opened_at:u64` + its
/// bytes as in `CMD_ASKED`; the digest is that of the bytes. `known` 1: who last opened the account of the person who becomes admin, and when; whoever did may
/// hold it. Show all of it.
pub const CMD_WAITS: u32 = 31;
/// `token[32] digest[32]` (of what this admin was shown) -> `challenge[32]`
pub const CMD_ASK_SECOND: u32 = 32;
/// a touch -> as `CMD_APPROVE`
pub const CMD_APPROVE_SECOND: u32 = 33;
/// `token[32]`: whoever proposed it takes it back
pub const CMD_TAKE_BACK: u32 = 34;
/// The next five answer with a request for the store. The kernel sends it and judges or hands back the store's answer.
/// `token[32]` + the name, for oneself
pub const CMD_SET_NAME: u32 = 35;
/// `token[32] user:u64`, for an admin
pub const CMD_DROP_NAME: u32 = 36;
/// `token[32] from:u64`: the names of the people from this number on, for who may ask `CMD_PEOPLE`
pub const CMD_ASK_NAMES: u32 = 37;
/// `token[32] from:u64`: the entries of the record from this number on, for an admin
pub const CMD_ASK_RECORD: u32 = 38;
/// `token[32] from:u64 at:u16` + the store's answer -> the `at`th item of it: `item:u8` (`ITEM_*`), and with `ITEM_GOOD` `user:u64` + the name
pub const CMD_NAME: u32 = 39;
/// The same for the record: `item:u8 ended:u8` and, with `ITEM_GOOD` or `ITEM_AFTER_A_GAP`, `number:u64 flaws:u8 missed:[u32; 4] changes:u64
/// at:u64 before:u64`, and for each event `at:u64` + `EV_LEN` bytes. A time of 0 is not known. `ended` 1: with this item, or with the
/// items before it, the record is whole up to the last entry that the store said it has kept.
pub const CMD_ENTRY: u32 = 40;
pub const ENTRY_HEAD: usize = 2 + 8 + 1 + 16 + 8 + 8 + 8;
pub const ENTRY_EVENT: usize = 8 + EV_LEN;
/// There are no more items in this answer.
pub const ITEM_NONE: u8 = 0;
pub const ITEM_GOOD: u8 = 1;
/// Good, but one before it is missing.
pub const ITEM_AFTER_A_GAP: u8 = 2;
/// This customer's device did not write it.
pub const ITEM_FOREIGN: u8 = 3;
/// The store gave no page.
pub const ITEM_NO_PAGE: u8 = 4;
/// -> nothing, or `flaw:u8` (`FLAW_*`): something is wrong with the record itself. Each one is an alert. Ask until there is nothing.
pub const CMD_FLAW: u32 = 41;
/// Entries at its end are gone, or never reached the store.
pub const FLAW_CUT: u8 = 1;
/// It has an entry that this customer's device did not write.
pub const FLAW_FOREIGN: u8 = 2;
/// The store has not kept an entry for five minutes.
pub const FLAW_LATE: u8 = 4;
/// -> `changes:u64 hardware_only:u8` of the customer's list (nothing: not known yet)
pub const CMD_LIST: u32 = 42;
/// One more than the highest command.
pub const CMDS: usize = 43;
/// Set in the command: a page asks this by itself, nobody has done anything. The answer is the same, and the idle time of the session
/// goes on. Only with a command that [`reads`]; with any other the answer is `ST_BAD_CMD`, and nothing happens.
pub const BY_ITSELF: u32 = 1 << 31;
/// The commands that only look at something for somebody who is signed in. Each input begins with the token.
pub const fn reads(cmd: u32) -> bool {
    matches!(cmd, CMD_WHO | CMD_KEYS | CMD_PEOPLE | CMD_CONFIRMED | CMD_OWNER_ASKED | CMD_WAITS)
}
/// A page may ask these by itself ([`BY_ITSELF`]).
pub const fn by_itself_too(cmd: u32) -> bool {
    reads(cmd) || matches!(cmd, CMD_ASK_NAMES | CMD_NAME)
}
/// One person in the answer to `CMD_PEOPLE`: `user:u64 role:u8 confirmed:u64`.
const PERSON_LEN: usize = 17;
/// What `CMD_WAITS` says before the change.
const WAITS_HEAD: usize = 32 + 8 + 1 + 8 + 8;

/// Can an answer to this command be this long? The kernel takes no other.
pub fn answer_len(cmd: u32, status: u32, n: usize) -> bool {
    match (status, cmd) {
        (ST_NO, _) => n == NO_LEN,
        (ST_BAD_INPUT | ST_BAD_CMD | ST_NOT_STARTED, _) => n == 0,
        (ST_OK, CMD_WHO | CMD_SIGN_IN | CMD_ENTER) => n == WHO_LEN,
        (ST_OK, CMD_OWNER) => n == 0 || n == 32,
        (ST_OK, CMD_CONFIRMED | CMD_WAY_BACK) => n == 0 || n == 8,
        (ST_OK, CMD_OWNER_ASKED) => n == 0 || n == 64,
        (ST_OK, CMD_PEOPLE) => n <= OUT_MAX && n % PERSON_LEN == 0,
        (ST_OK, CMD_KEYS) => n <= OUT_MAX,
        (ST_OK, CMD_ASK_SIGN_IN | CMD_ASK_ENROL | CMD_ASK_NEW_KEY | CMD_NEW_KEY | CMD_OWNER_CHANGE | CMD_ASK_CHANGE | CMD_ASK_SECOND) => n == 32,
        (ST_OK, CMD_EVENT) => n == 0 || n == EV_LEN,
        (ST_OK, CMD_HEALTH) => n == HEALTH_LEN,
        (ST_OK, CMD_APPROVE | CMD_APPROVE_SECOND) => n == 33,
        (ST_OK, CMD_WAITS) => (WAITS_HEAD + 1..=OUT_MAX).contains(&n),
        (ST_OK, CMD_SET_NAME | CMD_DROP_NAME | CMD_ASK_NAMES | CMD_ASK_RECORD) => n > 0 && n <= OUT_MAX,
        (ST_OK, CMD_NAME) => n == 1 || n > 9 && n <= OUT_MAX,
        (ST_OK, CMD_ENTRY) => n == 2 || n >= ENTRY_HEAD && n <= OUT_MAX && (n - ENTRY_HEAD) % ENTRY_EVENT == 0,
        (ST_OK, CMD_FLAW) => n <= 1,
        (ST_OK, CMD_LIST) => n == 0 || n == 9,
        (ST_OK, CMD_REPLIED | CMD_WRITTEN | CMD_RESUME) => n == 1,
        (ST_OK, CMD_NEED) => (NEED_HEAD..=OUT_MAX).contains(&n),
        (ST_OK, CMD_ASKED | CMD_THE_END) => n <= OUT_MAX,
        (ST_OK, _) => n == 0,
        _ => false,
    }
}

/// Self-test only: a crash on purpose, after the state was touched.
pub const CMD_SELFTEST_FAULT: u32 = 99;

/// Operations of `CMD_OWNER_CHANGE` and `CMD_ASK_CHANGE`: `kind:u8` and
pub const OP_INVITE: u8 = 1; // role:u8 key[32] until:u64
pub const OP_REMOVE_KEY: u8 = 2; // user:u64 + the credential id
pub const OP_ROLE: u8 = 3; // user:u64 role:u8
pub const OP_LEND: u8 = 4; // user:u64 role:u8 until:u64
pub const OP_RECOVER: u8 = 5; // user:u64 key[32] until:u64
pub const OP_REMOVE: u8 = 6; // user:u64
pub const OP_REVIEW: u8 = 7;
pub const OP_HARDWARE_ONLY: u8 = 8;
pub const OP_NEW_OWNER: u8 = 9; // key[32], with `CMD_OWNER_CHANGE` and `PROOF_NEW_OWNER`, or after `OP_ASK_OWNER` with `CMD_ASK_CHANGE` and `PROOF_ENROL`
pub const OP_ASK_OWNER: u8 = 10; // key[32]: the owner key is lost
pub const OP_KEEP_OWNER: u8 = 11;

/// Who asks (the browser's number and its address, IPv4 as `::ffff:a.b.c.d`) and the two clocks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ask {
    pub browser: [u8; 16],
    pub address: [u8; 16],
    /// Seconds since the start.
    pub up: u64,
    /// Seconds since 1970; 0 = not set, or no second source agrees. Then nobody signs in and nothing changes.
    pub clock: u64,
}
pub const ASK_LEN: usize = 48;

/// Builds an input or an output in a buffer. What does not fit is remembered, and `len` is then None.
pub struct W<'b> {
    b: &'b mut [u8],
    n: usize,
    full: bool,
}
impl<'b> W<'b> {
    pub fn new(b: &'b mut [u8]) -> Self {
        W { b, n: 0, full: false }
    }
    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        match self.n.checked_add(v.len()).and_then(|end| self.b.get_mut(self.n..end)) {
            Some(to) if !self.full => {
                to.copy_from_slice(v);
                self.n = self.n.saturating_add(v.len());
            }
            _ => self.full = true,
        }
        self
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.raw(&[v])
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.raw(&v.to_le_bytes())
    }
    /// A variable part.
    pub fn var(&mut self, v: &[u8]) -> &mut Self {
        match u16::try_from(v.len()) {
            Ok(n) => self.raw(&n.to_le_bytes()).raw(v),
            Err(_) => {
                self.full = true;
                self
            }
        }
    }
    pub fn ask(&mut self, a: &Ask) -> &mut Self {
        self.raw(&a.browser).raw(&a.address).u64(a.up).u64(a.clock)
    }
    pub fn len(&self) -> Option<usize> {
        (!self.full).then_some(self.n)
    }
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }
}

/// Reads an input or an output. Each part is there in full, or None.
pub struct R<'b>(pub &'b [u8]);
impl<'b> R<'b> {
    pub fn raw(&mut self, n: usize) -> Option<&'b [u8]> {
        let (a, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(a)
    }
    pub fn arr<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.raw(N)?.try_into().ok()
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(u8::from_le_bytes(self.arr()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.arr()?))
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.arr()?))
    }
    pub fn var(&mut self) -> Option<&'b [u8]> {
        let n = u16::from_le_bytes(self.arr()?);
        self.raw(n as usize)
    }
    pub fn ask(&mut self) -> Option<Ask> {
        Some(Ask { browser: self.arr()?, address: self.arr()?, up: self.u64()?, clock: self.u64()? })
    }
    /// Nothing may be left over.
    pub fn end(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

/// Why something was refused. The numbers of `why` are `heqk-idsrv`'s (`no_of`); 7 = the session is over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct No {
    pub why: u8,
    pub detail: u8,
    /// Whose passkey it was, if that is known; 0 = not known.
    pub user: u64,
}
pub const NO_LEN: usize = 10;
/// The `why` that a page has to tell apart. Not now, ask again: the list is not read yet, one change at a time, or it is being written.
pub const WHY_NOT_LOADED: u8 = 1;
pub const WHY_BUSY: u8 = 3;
pub const WHY_WRITING: u8 = 25;
pub const WHY_NOT_SIGNED_IN: u8 = 4;
/// The session is over.
pub const WHY_ENDED: u8 = 7;
/// Another change waits for a second admin.
pub const WHY_ANOTHER_WAITS: u8 = 8;
/// The list does not allow this change. With `detail` [`DETAIL_OWNER_KEY`] it takes the owner key.
pub const WHY_CHANGE: u8 = 24;
pub const DETAIL_OWNER_KEY: u8 = 19;
/// Of [`WHY_CHANGE`]: it is no longer the next change, because somebody else's came first.
pub const DETAIL_ORDER: u8 = 2;
impl No {
    pub fn read(b: &[u8]) -> Option<No> {
        let mut r = R(b);
        let n = No { why: r.u8()?, detail: r.u8()?, user: r.u64()? };
        r.end()?;
        Some(n)
    }
}

/// One event of the server, by numbers only.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Ev {
    pub kind: u8,
    /// What a change did (`WHAT_*`), which attack it looks like, why a session ended or something was refused.
    pub what: u8,
    /// The new role of a change, else 0; or the detail of a refusal.
    pub role: u8,
    /// `F_*`
    pub flags: u8,
    /// Who did it; 0 is the owner key.
    pub by: u64,
    pub whom: u64,
    /// The number of the change; how many refusals, addresses or areas led to a finding.
    pub number: u64,
    /// Until when a role is lent.
    pub until: u64,
    pub address: [u8; 16],
}
pub const EV_LEN: usize = 52;
/// Somebody has to be told at once.
pub const F_ALERT: u8 = 1;
/// The change took away an admin, or the admin role.
pub const F_ADMIN_LESS: u8 = 2;
/// `by` is known.
pub const F_BY: u8 = 4;

pub const EV_SIGNED_IN: u8 = 1;
pub const EV_SIGNED_OUT: u8 = 2;
pub const EV_SESSION_ENDED: u8 = 3;
pub const EV_REFUSED: u8 = 4;
pub const EV_PROPOSED: u8 = 5;
pub const EV_CHANGED: u8 = 6;
pub const EV_RELOADING: u8 = 7;
pub const EV_STOPPED: u8 = 8;
pub const EV_RESUMED: u8 = 9;
pub const EV_ATTACK: u8 = 10;
pub const EV_NAMED: u8 = 11;
pub const EV_NAME_DROPPED: u8 = 12;
pub const EV_MAX: u8 = 12;

pub const WHAT_INVITED: u8 = 1;
pub const WHAT_ENROLLED: u8 = 2;
pub const WHAT_KEY_ADDED: u8 = 3;
pub const WHAT_KEY_REMOVED: u8 = 4;
pub const WHAT_ROLE: u8 = 5;
pub const WHAT_LENT: u8 = 6;
pub const WHAT_RECOVERED: u8 = 7;
pub const WHAT_REMOVED: u8 = 8;
pub const WHAT_REVIEWED: u8 = 9;
pub const WHAT_HARDWARE_ONLY: u8 = 10;
pub const WHAT_NEW_OWNER: u8 = 11;
pub const WHAT_OWNER_ASKED: u8 = 12;
pub const WHAT_OWNER_KEPT: u8 = 13;

pub const ROLE_MAX: u8 = 4;

impl Ev {
    pub fn write(&self, w: &mut W) {
        w.raw(&[self.kind, self.what, self.role, self.flags]).u64(self.by).u64(self.whom).u64(self.number).u64(self.until).raw(&self.address);
    }
    /// None for a length or a kind that there is not.
    pub fn read(b: &[u8]) -> Option<Ev> {
        let mut r = R(b);
        let [kind, what, role, flags] = r.arr()?;
        let e = Ev { kind, what, role, flags, by: r.u64()?, whom: r.u64()?, number: r.u64()?, until: r.u64()?, address: r.arr()? };
        r.end()?;
        (1..=EV_MAX).contains(&kind).then_some(e)
    }
}

/// The kernel's line about one open session. A server that was taken over could name anybody for any token; its answer has to
/// fit this line, which the kernel wrote itself after the sign-in was on record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Line {
    /// SHA-256 of the token.
    pub token: [u8; 32],
    pub user: u64,
    /// The role at sign-in.
    pub role: u8,
    /// Seconds since the start.
    pub began: u64,
}

impl Line {
    /// Is this a possible answer about this session: the same person, a role that exists, never a higher one?
    pub fn fits(&self, user: u64, role: u8) -> bool {
        user == self.user && user != 0 && role >= 1 && role <= self.role
    }
    /// May this event have given the person more than the line says? Then the session needs a new sign-in. A review confirms
    /// everybody at once, and an admin who was late with it had signed in as a viewer: the event names only who reviewed.
    pub fn outgrown(&self, e: &Ev) -> bool {
        e.kind == EV_CHANGED
            && match e.what {
                WHAT_ROLE | WHAT_LENT => self.user == e.whom && e.role > self.role,
                WHAT_REVIEWED => self.role == 1,
                _ => false,
            }
    }
}

/// `N` lines, in fixed memory.
pub struct Lines<const N: usize>([Option<Line>; N]);
impl<const N: usize> Default for Lines<N> {
    fn default() -> Self {
        Self::new()
    }
}
impl<const N: usize> Lines<N> {
    pub const fn new() -> Self {
        Lines([None; N])
    }
    pub fn find(&self, token: &[u8; 32]) -> Option<Line> {
        // every line is compared in full, so that the time does not tell how much of a guess was right
        self.0.iter().flatten().fold(None, |hit, l| if same(&l.token, token) { Some(*l) } else { hit })
    }
    /// `false`: no room. The caller then signs the session out again: no session without a line.
    #[must_use]
    pub fn add(&mut self, l: Line) -> bool {
        match self.0.iter_mut().find(|s| s.is_none()) {
            Some(s) => {
                *s = Some(l);
                true
            }
            None => false,
        }
    }
    /// Remove the lines `which` names. How many there were.
    pub fn drop(&mut self, which: impl Fn(&Line) -> bool) -> usize {
        let mut n = 0usize;
        for s in self.0.iter_mut() {
            if s.as_ref().is_some_and(&which) {
                *s = None;
                n = n.saturating_add(1);
            }
        }
        n
    }
    pub fn count(&self) -> usize {
        self.0.iter().flatten().count()
    }
}

fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    core::hint::black_box(a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y))) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_and_read_again() {
        let a = Ask { browser: [1; 16], address: [2; 16], up: 3, clock: 4 };
        let mut b = [0u8; 80];
        let mut w = W::new(&mut b);
        w.ask(&a).u8(5).var(b"abc").var(b"");
        let n = w.len().unwrap();
        assert_eq!(n, ASK_LEN + 1 + 5 + 2);
        let mut r = R(&b[..n]);
        assert_eq!((r.ask(), r.u8(), r.var(), r.var(), r.end()), (Some(a), Some(5), Some(&b"abc"[..]), Some(&b""[..]), Some(())));
        assert_eq!((r.u8(), r.var(), R(&[9, 0, 1]).var()), (None, None, None));
        // too much: no length, whatever comes after
        let mut w = W::new(&mut b[..4]);
        assert_eq!(w.raw(&[0; 5]).u8(1).len(), None);
    }

    #[test]
    fn events_have_one_form() {
        let e = Ev { kind: EV_CHANGED, what: WHAT_ROLE, role: 4, flags: F_ALERT | F_BY, by: 1, whom: 2, number: 3, until: 4, address: [5; 16] };
        let mut b = [0u8; EV_LEN];
        let mut w = W::new(&mut b);
        e.write(&mut w);
        assert_eq!(w.len(), Some(EV_LEN));
        assert_eq!(Ev::read(&b), Some(e));
        assert_eq!((Ev::read(&b[1..]), Ev::read(&[0; EV_LEN]), Ev::read(&[EV_MAX + 1; EV_LEN])), (None, None, None));
    }

    #[test]
    fn an_answer_has_to_fit_the_line() {
        let l = Line { token: [1; 32], user: 7, role: 3, began: 10 };
        assert!(l.fits(7, 3) && l.fits(7, 1));
        // another person, a higher role, no role, the owner's number
        assert!(!l.fits(8, 3) && !l.fits(7, 4) && !l.fits(7, 0) && !Line { user: 0, ..l }.fits(0, 1));
        // a role that went up, for this person; a review, for everybody who came in as a viewer
        let ev = |what, whom, role| Ev { kind: EV_CHANGED, what, whom, role, ..Ev::default() };
        assert!(l.outgrown(&ev(WHAT_ROLE, 7, 4)) && l.outgrown(&ev(WHAT_LENT, 7, 4)) && Line { role: 1, ..l }.outgrown(&ev(WHAT_REVIEWED, 9, 0)));
        assert!(!l.outgrown(&ev(WHAT_ROLE, 7, 3)) && !l.outgrown(&ev(WHAT_ROLE, 8, 4)) && !l.outgrown(&ev(WHAT_REVIEWED, 7, 0)) && !l.outgrown(&ev(WHAT_KEY_ADDED, 7, 4)));
        assert!(!l.outgrown(&Ev { kind: EV_RESUMED, ..ev(WHAT_ROLE, 7, 4) }));
        let mut s = Lines::<2>::new();
        assert!(s.add(l) && s.add(Line { token: [2; 32], user: 8, ..l }) && !s.add(Line { token: [3; 32], ..l }));
        assert_eq!((s.find(&[2; 32]).map(|l| l.user), s.find(&[3; 32]), s.count()), (Some(8), None, 2));
        assert_eq!((s.drop(|l| l.user == 7), s.find(&[1; 32]), s.count()), (1, None, 1));
    }
}
