// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The commands of `el0-iam`, the isolated sign-in server (ADR 0092 D1): bytes in, bytes out.
//!
//! `heqk_idhost::Host` is one customer's sign-in as a whole. This crate puts it behind `hal::iamabi`: it reads a command,
//! makes the call and writes the answer, and holds nothing else but the number of the open job. It is safe code without an
//! index, an unwrap or an unchecked sum, and the host tests run it as the server does. `el0-iam` is the shell around it.
//!
//! The kernel does not trust what comes out of here. It checks the form of each answer, and the answer about a session has
//! to fit the line the kernel wrote at sign-in (`hal::iamabi::Line`).
//!
//! With `START_RECORDS` the record of who did what goes into the store as well (`heqk_idhost::record`). A device that keeps its
//! own record does without.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use hal::iamabi::*;
use heqk_iam::{Ended, Refusal, Time, Visitor, Why};
use heqk_idhost::record::{Check, Flaw, Record, MAX_PLAIN};
use heqk_idhost::{watch::Finding, Accepted, Alarm, Event, Health, Host, Job, Need, What, Written, MAX_NOTE};
use heqk_idlog::{Op, Proof, Refused, Role, Site, Touch, MAX_CHANGE, OWNER};
use heqk_idstore::{CustomerKey, Reply, MAX_NAME};

/// 16 people with 32 passkeys, 16 open questions, 64 sessions.
type Customer = Host<16, 32, 16, 64>;

/// A place for each session, also for the kernel's lines.
pub const SESSIONS: usize = 64;

// The longest answer of the store with its head fits in, and the longest note or request with its head out.
const _: () = assert!(ASK_LEN + 44 + heqk_idstore::MAX_REPLY <= IN_MAX && NEED_HEAD + MAX_NOTE <= OUT_MAX);

pub struct Srv {
    host: Customer,
    started: bool,
    /// The job that is open, and the number the kernel knows it by.
    job: Option<(u64, Job)>,
    jobs: u64,
    /// With `START_RECORDS`, and its own open job.
    record: Option<Record>,
    entry: Option<(u64, Job)>,
}

impl Default for Srv {
    fn default() -> Self {
        Self::new()
    }
}

/// How a command ends, if not well.
enum Out {
    Input,
    Command,
    NotStarted,
    No(No),
}
impl From<heqk_idhost::No> for Out {
    fn from(n: heqk_idhost::No) -> Self {
        Out::No(no_of(n))
    }
}
type Res = Result<(), Out>;

fn has<T>(v: Option<T>) -> Result<T, Out> {
    v.ok_or(Out::Input)
}

/// The commands that [`reads`] names.
fn read(h: &mut Customer, cmd: u32, r: &mut R, w: &mut W, v: Visitor, time: Time) -> Res {
    match cmd {
        CMD_WHO => {
            let token = has(r.arr())?;
            has(r.end())?;
            let (user, role) = h.who(&token, v, time)?;
            w.u64(user).u8(role as u8);
        }
        CMD_KEYS => {
            let (token, user) = (has(r.arr())?, has(r.u64())?);
            has(r.end())?;
            for (k, here) in h.keys(&token, v, (user != 0).then_some(user), time)? {
                let copies = if k.device_bound { 0 } else { KEY_COPIES };
                w.u64(k.added).u8(copies | if here { KEY_HERE } else { 0 }).var(k.id);
            }
        }
        CMD_PEOPLE => {
            let token = has(r.arr())?;
            has(r.end())?;
            for (user, role, confirmed) in h.people(&token, v, time)? {
                w.u64(user).u8(role as u8).u64(confirmed);
            }
        }
        CMD_CONFIRMED => {
            let token = has(r.arr())?;
            has(r.end())?;
            if let Some(since) = h.confirmed(&token, v, time)? {
                w.u64(since);
            }
        }
        CMD_OWNER_ASKED => {
            let token = has(r.arr())?;
            has(r.end())?;
            if let Some(a) = h.owner_asked(&token, v, time)? {
                let from = a.time.saturating_add(heqk_idlog::OWNER_WAIT_SECS);
                w.u64(a.by).u64(a.time).u64(from).u64(from.saturating_add(heqk_idlog::OWNER_FINISH_SECS)).raw(&a.key);
            }
        }
        CMD_WAITS => {
            let token = has(r.arr())?;
            has(r.end())?;
            let p = h.waits(&token, v, time)?;
            let (by, at) = p.opened.unwrap_or((0, 0));
            w.raw(&p.digest).u64(p.change.author).u8(p.opened.is_some() as u8).u64(by).u64(at);
            let mut bytes = [0; MAX_CHANGE];
            let n = heqk_idlog::encode(&p.change, &mut bytes).ok_or(Out::Input)?;
            w.raw(bytes.get(..n).unwrap_or_default());
        }
        _ => return Err(Out::Command),
    }
    Ok(())
}

impl Srv {
    /// Large: only for a static.
    pub const fn new() -> Self {
        Srv { host: Host::empty(), started: false, job: None, jobs: 0, record: None, entry: None }
    }

    /// One command. The status, and how many bytes of `out` are the answer.
    pub fn run(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> (u32, usize) {
        let mut w = W::new(out);
        let r = self.command(cmd, input, &mut w);
        match (r, w.len()) {
            (Ok(()), Some(n)) => (ST_OK, n),
            // no answer is that long; without room for it there is none
            (Ok(()), None) => (ST_BAD_INPUT, 0),
            (Err(Out::Input), _) => (ST_BAD_INPUT, 0),
            (Err(Out::Command), _) => (ST_BAD_CMD, 0),
            (Err(Out::NotStarted), _) => (ST_NOT_STARTED, 0),
            (Err(Out::No(n)), _) => {
                let mut w = W::new(out);
                w.u8(n.why).u8(n.detail).u64(n.user);
                (ST_NO, w.len().unwrap_or(0))
            }
        }
    }

    /// The self-test's crash happens after this: the state is not what it was.
    pub fn wreck(&mut self) {
        self.started = false;
    }

    fn command(&mut self, cmd: u32, input: &[u8], w: &mut W) -> Res {
        let mut r = R(input);
        let ask = has(r.ask())?;
        let time = Time { up: ask.up, clock: (ask.clock != 0).then_some(ask.clock) };
        let v = Visitor::v6(ask.browser, ask.address);
        let by_itself = cmd & BY_ITSELF != 0;
        let cmd = cmd & !BY_ITSELF;
        if by_itself && !by_itself_too(cmd) {
            return Err(Out::Command);
        }
        if cmd == CMD_START {
            return self.start(&mut r);
        }
        if !self.started {
            return Err(Out::NotStarted);
        }
        let h = &mut self.host;
        match cmd {
            CMD_NEED => {
                has(r.end())?;
                let mut buf = [0u8; MAX_NOTE];
                if let Some(record) = &mut self.record {
                    if let Some((j, n)) = record.need(h, time, &mut buf) {
                        self.jobs = self.jobs.wrapping_add(1);
                        self.entry = Some((self.jobs, j));
                        w.u8(NEED_SEND).u64(self.jobs).raw(buf.get(..n).unwrap_or(&[]));
                        return Ok(());
                    }
                    // the next change waits until this one is on record
                    if record.holds() {
                        w.u8(NEED_NOTHING).u64(0);
                        return Ok(());
                    }
                }
                let (what, job, n) = match h.need(time, &mut buf) {
                    Need::Nothing => (NEED_NOTHING, None, 0),
                    Need::Tell => (NEED_TELL, None, 0),
                    Need::Keep(j, n) => (NEED_KEEP, Some(j), n),
                    Need::Send(j, n) => (NEED_SEND, Some(j), n),
                };
                if let Some(j) = job {
                    self.jobs = self.jobs.wrapping_add(1);
                    self.job = Some((self.jobs, j));
                }
                w.u8(what).u64(if job.is_some() { self.jobs } else { 0 }).raw(buf.get(..n).unwrap_or(&[]));
            }
            CMD_KEPT => {
                let n = has(r.u64())?;
                has(r.end())?;
                if let Some((_, job)) = self.job.take_if(|(open, _)| *open == n) {
                    h.kept(job);
                }
            }
            CMD_REPLIED => {
                let (n, answered) = (has(r.u64())?, has(r.u8())?);
                let reply = has(r.var())?;
                has(r.end())?;
                if let (Some(record), Some((_, job))) = (&mut self.record, self.entry.take_if(|(open, _)| *open == n)) {
                    record.replied(h, job, (answered == 1).then_some(reply), time);
                    w.u8(0);
                    return Ok(());
                }
                let more = match self.job {
                    Some((open, job)) if open == n => h.replied(job, (answered == 1).then_some(reply), time),
                    _ => false,
                };
                self.job.take_if(|(open, _)| !more && *open == n);
                w.u8(more as u8);
            }
            CMD_EVENT => {
                has(r.end())?;
                let event = match &mut self.record {
                    Some(record) => record.take_one(h, time),
                    None => h.event(),
                };
                if let Some(e) = event {
                    event_of(&e).write(w);
                }
            }
            CMD_FLAW => {
                has(r.end())?;
                if let Some(f) = self.record.as_mut().and_then(|record| record.flaw(h, time)) {
                    w.u8(flaw_of(f));
                }
            }
            CMD_HEALTH => {
                has(r.end())?;
                let (health, alarm, number) = match h.health() {
                    Health::Loading => (0, 0, 0),
                    Health::Writing => (1, 0, 0),
                    Health::Ready => (2, 0, 0),
                    Health::Stopped(a) => (3, alarm_of(&a).0, alarm_of(&a).1),
                };
                w.u8(health).u8(alarm).u64(number).u64(h.changes());
                let missed = if self.record.is_some() { Default::default() } else { h.missed() };
                for n in missed {
                    w.raw(&n.to_le_bytes());
                }
            }
            c if reads(c) => {
                // the token stays in the input: the command reads it again
                let token = has(R(r.0).arr())?;
                let mut look = |h: &mut Customer| read(h, c, &mut r, w, v, time);
                return if by_itself { h.by_itself(&token, look) } else { look(h) };
            }
            CMD_ASK_SIGN_IN => {
                let random = has(r.arr())?;
                has(r.end())?;
                w.raw(&h.ask_sign_in(v, time, random)?);
            }
            CMD_SIGN_IN => {
                let token = has(r.arr())?;
                let t = has(touch(&mut r))?;
                has(r.end())?;
                let (user, role) = h.sign_in(v, &t, time, &token)?;
                w.u64(user).u8(role as u8);
            }
            CMD_ENTER => {
                let (token, signature) = (has(r.arr())?, has(r.var())?);
                has(r.end())?;
                let (user, role) = h.enter(v, signature, time, &token)?;
                w.u64(user).u8(role as u8);
            }
            CMD_OWNER => {
                has(r.end())?;
                if let Some(key) = h.owner() {
                    w.raw(key);
                }
            }
            CMD_WAY_BACK => {
                has(r.end())?;
                if let Some(user) = h.way_back() {
                    w.u64(user);
                }
            }
            CMD_SIGN_OUT => {
                let token = has(r.arr())?;
                has(r.end())?;
                h.sign_out(&token);
            }
            CMD_SIGN_OUT_ALL => {
                let token = has(r.arr())?;
                has(r.end())?;
                h.sign_out_everywhere(&token, v, time)?;
            }
            CMD_ASK_ENROL => {
                let (invited, random) = (has(r.u64())?, has(r.arr())?);
                has(r.end())?;
                w.raw(&h.ask_enrol(v, invited, time, random)?);
            }
            CMD_ASK_NEW_KEY => {
                let (token, random) = (has(r.arr())?, has(r.arr())?);
                has(r.end())?;
                w.raw(&h.ask_new_key(&token, v, time, random)?);
            }
            CMD_NEW_KEY => {
                let (client, attestation) = (has(r.var())?, has(r.var())?);
                has(r.end())?;
                w.raw(&h.new_key(v, client, attestation, time)?);
            }
            CMD_OWNER_CHANGE => {
                let op = has(operation(&mut r))?;
                has(r.end())?;
                w.raw(&h.owner_change(v, op, time)?);
            }
            CMD_ASK_CHANGE => {
                let token = has(r.arr())?;
                let op = has(operation(&mut r))?;
                has(r.end())?;
                w.raw(&h.ask_change(&token, v, op, time)?);
            }
            CMD_LIST => {
                has(r.end())?;
                if let Some(only) = h.hardware_only() {
                    w.u64(h.changes()).u8(only as u8);
                }
            }
            CMD_ASKED => {
                has(r.end())?;
                if let Some((bytes, _)) = h.asked(v) {
                    w.raw(bytes);
                }
            }
            CMD_APPROVE => {
                let proof = match has(r.u8())? {
                    PROOF_OWNER => Proof::Owner(has(r.arr())?),
                    PROOF_TOUCH => Proof::Touch(has(touch(&mut r))?),
                    PROOF_ENROL => Proof::Enrol(has(r.arr())?, has(touch(&mut r))?),
                    PROOF_NEW_OWNER => Proof::NewOwner(has(r.arr())?, has(r.arr())?, has(touch(&mut r))?),
                    _ => return Err(Out::Input),
                };
                has(r.end())?;
                match h.approve(v, &proof, time)? {
                    Accepted::Writing(digest) => w.u8(0).raw(&digest),
                    Accepted::WaitsForSecond => w.u8(1).raw(&[0; 32]),
                };
            }
            CMD_ASK_SECOND => {
                let (token, shown) = (has(r.arr())?, has(r.arr())?);
                has(r.end())?;
                w.raw(&h.ask_second(&token, v, &shown, time)?);
            }
            CMD_APPROVE_SECOND => {
                let t = has(touch(&mut r))?;
                has(r.end())?;
                match h.approve_second(v, &t, time)? {
                    Accepted::Writing(digest) => w.u8(0).raw(&digest),
                    Accepted::WaitsForSecond => w.u8(1).raw(&[0; 32]),
                };
            }
            CMD_TAKE_BACK => {
                let token = has(r.arr())?;
                has(r.end())?;
                h.take_back(&token, v, time)?;
            }
            CMD_SET_NAME => {
                let (token, name) = (has(r.arr())?, has(r.var())?);
                has(r.end())?;
                has(core::str::from_utf8(name).ok().filter(|n| is_name(n)))?;
                let mut buf = [0u8; REQUEST];
                let n = h.set_name(&token, v, name, time, &mut buf)?;
                w.raw(buf.get(..n).unwrap_or(&[]));
            }
            CMD_DROP_NAME | CMD_ASK_NAMES | CMD_ASK_RECORD => {
                let (token, number) = (has(r.arr())?, has(r.u64())?);
                has(r.end())?;
                let mut buf = [0u8; REQUEST];
                let n = match cmd {
                    CMD_DROP_NAME => h.drop_name(&token, v, number, time, &mut buf),
                    CMD_ASK_NAMES if by_itself => h.by_itself(&token, |h| h.ask_names(&token, v, number, time, &mut buf)),
                    CMD_ASK_NAMES => h.ask_names(&token, v, number, time, &mut buf),
                    _ => h.ask_record(&token, v, number, time, &mut buf),
                }?;
                w.raw(buf.get(..n).unwrap_or(&[]));
            }
            CMD_NAME | CMD_ENTRY => {
                let (token, from, at) = (has(r.arr())?, has(r.u64())?, has(r.arr())?);
                let at = usize::from(u16::from_le_bytes(at));
                let page = has(r.var())?;
                has(r.end())?;
                // the store took its time: may this person still see it?
                let mut buf = [0u8; REQUEST];
                if cmd == CMD_NAME {
                    if by_itself { h.by_itself(&token, |h| h.ask_names(&token, v, from, time, &mut buf))? } else { h.ask_names(&token, v, from, time, &mut buf)? };
                    name(h, page, at, w);
                } else {
                    h.ask_record(&token, v, from, time, &mut buf)?;
                    entry(h, self.record.as_ref(), page, from, at, time, w);
                }
            }
            CMD_WITHDRAW => {
                has(r.end())?;
                h.withdraw(v);
            }
            CMD_WRITTEN => {
                let digest = has(r.arr())?;
                has(r.end())?;
                let written = match &self.record {
                    Some(record) => record.written(h, &digest),
                    None => h.written(&digest),
                };
                w.u8(match written {
                    Written::Unknown => 0,
                    Written::NotYet => 1,
                    Written::WillBe => 2,
                    Written::Yes => 3,
                });
            }
            CMD_THE_END => {
                has(r.end())?;
                if let Some(end) = h.the_end() {
                    w.raw(&end);
                }
            }
            CMD_RESUME => {
                let signature = has(r.arr())?;
                has(r.end())?;
                w.u8(h.resume(&signature) as u8);
            }
            CMD_NOT_PERMITTED => {
                let (user, area) = (has(r.u64())?, has(r.u8())?);
                has(r.end())?;
                h.not_permitted(user, area, v, time);
            }
            _ => return Err(Out::Command),
        }
        Ok(())
    }

    fn start(&mut self, r: &mut R) -> Res {
        use heqk_idhost::Start;
        let (tenant, owner, rp, key) = (has(r.arr())?, has(r.arr())?, has(r.arr::<32>())?, has(r.arr::<32>())?);
        let (kind, random) = (has(r.u8())?, has(r.arr())?);
        let (origin, note) = (has(r.var())?, has(r.var())?);
        has(r.end())?;
        let origin = has(core::str::from_utf8(origin).ok())?;
        let start = match kind & !START_RECORDS {
            START_FIRST if note.is_empty() => Start::First,
            START_KEPT => Start::Kept(note),
            START_NO_NOTE if note.is_empty() => Start::NoNote(random),
            _ => return Err(Out::Input),
        };
        if self.started || !self.host.start(tenant, owner, Site { origin, rp_id_hash: &rp }, CustomerKey::new(&key), start) {
            return Err(Out::No(No { why: NO_START, detail: 0, user: 0 }));
        }
        self.started = true;
        self.record = (kind & START_RECORDS != 0).then(Record::new);
        Ok(())
    }
}

/// The longest request about names and the record: a name with its head.
const REQUEST: usize = 1 + 16 + 8 + MAX_NAME;

/// A name that looks like what it is: no control characters, and none that turn the direction of the text around it.
fn is_name(n: &str) -> bool {
    !n.trim().is_empty() && !n.chars().any(|c| c.is_control() || matches!(c, '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
}

fn name(h: &Customer, page: &[u8], at: usize, w: &mut W) {
    let Some(Reply::Page(mut page)) = Reply::decode(page) else {
        w.u8(ITEM_NO_PAGE);
        return;
    };
    let mut plain = [0u8; MAX_NAME];
    match page.nth(at).map(|item| h.name(item, &mut plain)) {
        None => w.u8(ITEM_NONE),
        Some(None) => w.u8(ITEM_FOREIGN),
        Some(Some((user, n))) => w.u8(ITEM_GOOD).u64(user).raw(plain.get(..n).unwrap_or(&[])),
    };
}

/// The items before this one are read again: what is missing is known only from all of them.
fn entry(h: &Customer, record: Option<&Record>, page: &[u8], from: u64, at: usize, time: Time, w: &mut W) {
    let ended = |check: &Check| record.is_some_and(|r| check.ended(r)) as u8;
    let mut check = Check::new(from);
    let Some(Reply::Page(page)) = Reply::decode(page) else {
        w.u8(ITEM_NO_PAGE).u8(0);
        return;
    };
    let mut plain = [0u8; MAX_PLAIN];
    for (i, item) in page.enumerate() {
        let e = h.recorded(item, &mut plain);
        let follows = e.as_ref().is_some_and(|e| check.follows(e, time.clock));
        if i < at {
            continue;
        }
        let Some(e) = e else {
            w.u8(ITEM_FOREIGN).u8(ended(&check));
            return;
        };
        let flaws = e.flaws().fold(0, |all, f| all | flaw_of(f));
        w.u8(if follows { ITEM_GOOD } else { ITEM_AFTER_A_GAP }).u8(ended(&check)).u64(e.number).u8(flaws);
        for n in e.missed {
            w.raw(&n.to_le_bytes());
        }
        w.u64(e.changes).u64(e.at.unwrap_or(0)).u64(e.before.unwrap_or(0));
        for (at, event) in e.events() {
            event_of(&event).write(w.u64(at.unwrap_or(0)));
        }
        return;
    }
    w.u8(ITEM_NONE).u8(ended(&check));
}

fn flaw_of(f: Flaw) -> u8 {
    match f {
        Flaw::Cut => FLAW_CUT,
        Flaw::Foreign => FLAW_FOREIGN,
        Flaw::Late => FLAW_LATE,
    }
}

fn touch<'b>(r: &mut R<'b>) -> Option<Touch<'b>> {
    Some(Touch { credential_id: r.var()?, client_data: r.var()?, auth_data: r.var()?, signature: r.var()? })
}

fn role(n: u8) -> Option<Role> {
    [Role::Viewer, Role::Analyst, Role::Responder, Role::Admin].into_iter().find(|r| *r as u8 == n)
}

fn operation<'b>(r: &mut R<'b>) -> Option<Op<'b>> {
    Some(match r.u8()? {
        OP_INVITE => Op::Invite { role: role(r.u8()?)?, key: r.arr()?, until: r.u64()? },
        OP_REMOVE_KEY => Op::RemoveKey { user: r.u64()?, id: r.var()? },
        OP_ROLE => Op::SetRole { user: r.u64()?, role: role(r.u8()?)? },
        OP_LEND => Op::Lend { user: r.u64()?, role: role(r.u8()?)?, until: r.u64()? },
        OP_RECOVER => Op::Recover { user: r.u64()?, key: r.arr()?, until: r.u64()? },
        OP_REMOVE => Op::RemoveUser { user: r.u64()? },
        OP_REVIEW => Op::Review,
        OP_HARDWARE_ONLY => Op::HardwareOnly,
        OP_NEW_OWNER => Op::NewOwner { key: r.arr()? },
        OP_ASK_OWNER => Op::AskOwner { key: r.arr()? },
        OP_KEEP_OWNER => Op::KeepOwner,
        _ => return None,
    })
}

/// `No::why` when the server cannot start with what it was given: another customer's note, or it runs already.
pub const NO_START: u8 = 9;

const fn ended_of(e: &Ended) -> u8 {
    match e {
        Ended::Person => 1,
        Ended::Key => 2,
        Ended::Age => 3,
        Ended::Idle => 4,
        Ended::NoClock => 5,
    }
}

const fn why_of(w: &Why) -> (u8, u8) {
    match w {
        Why::NoClock => (16, 0),
        Why::TooMany => (17, 0),
        Why::NotAsked => (18, 0),
        Why::TooLate => (19, 0),
        Why::Tenant => (20, 0),
        Why::Unknown => (21, 0),
        Why::Answer(d) => (22, *d as u8),
        Why::CopiedKey => (23, 0),
        Why::Change(d) => (24, *d as u8),
        Why::Writing => (25, 0),
        Why::Space => (26, 0),
    }
}

// what `hal::iamabi` has names for
const _: () = {
    assert!(no_of(heqk_idhost::No::NotLoaded).why == WHY_NOT_LOADED && no_of(heqk_idhost::No::Busy).why == WHY_BUSY);
    assert!(no_of(heqk_idhost::No::NotSignedIn).why == WHY_NOT_SIGNED_IN && no_of(heqk_idhost::No::AnotherWaits).why == WHY_ANOTHER_WAITS);
    assert!(no_of(heqk_idhost::No::Ended(Ended::Idle)).why == WHY_ENDED && why_of(&Why::Writing).0 == WHY_WRITING);
    let (why, detail) = why_of(&Why::Change(Refused::OwnerKey));
    assert!(why == WHY_CHANGE && detail == DETAIL_OWNER_KEY);
    assert!(why_of(&Why::Change(Refused::Order)).1 == DETAIL_ORDER);
};

/// The numbers of `hal::iamabi::No`.
const fn no_of(n: heqk_idhost::No) -> No {
    use heqk_idhost::No as N;
    let (why, detail, user) = match n {
        N::NotLoaded => (1, 0, 0),
        N::Stopped => (2, 0, 0),
        N::Busy => (3, 0, 0),
        N::NotSignedIn => (4, 0, 0),
        N::NotAllowed => (5, 0, 0),
        N::NothingWaits => (6, 0, 0),
        N::Ended(e) => (7, ended_of(&e), 0),
        N::AnotherWaits => (8, 0, 0),
        N::Refused(Refusal { why, user }) => (why_of(&why).0, why_of(&why).1, if let Some(user) = user { user } else { 0 }),
    };
    No { why, detail, user }
}

fn alarm_of(a: &Alarm) -> (u8, u64) {
    match a {
        Alarm::RolledBack => (1, 0),
        Alarm::Foreign(n) => (2, *n),
        Alarm::OldNote(n) => (3, *n),
        Alarm::NoNote => (4, 0),
        Alarm::NotTaken => (5, 0),
        Alarm::Own => (6, 0),
    }
}

fn event_of(e: &Event) -> Ev {
    let by = |kind: u8, user: u64| Ev { kind, by: user, flags: F_BY, ..Ev::default() };
    let mut out = match e {
        Event::SignedIn(u) => by(EV_SIGNED_IN, *u),
        Event::SignedOut(u) => by(EV_SIGNED_OUT, *u),
        Event::SessionEnded(u, why) => Ev { what: ended_of(why), ..by(EV_SESSION_ENDED, *u) },
        Event::Refused(r) => {
            let (what, role) = why_of(&r.why);
            Ev { kind: EV_REFUSED, what, role, by: r.user.unwrap_or(0), flags: if r.user.is_some() { F_BY } else { 0 }, ..Ev::default() }
        }
        Event::Proposed { by: u } => by(EV_PROPOSED, *u),
        Event::Changed { number, by: author, whom, what, admin_less } => {
            let (what, role, until) = match what {
                What::Invited => (WHAT_INVITED, 0, 0),
                What::Enrolled => (WHAT_ENROLLED, 0, 0),
                What::KeyAdded => (WHAT_KEY_ADDED, 0, 0),
                What::KeyRemoved => (WHAT_KEY_REMOVED, 0, 0),
                What::Role(r) => (WHAT_ROLE, *r as u8, 0),
                What::Lent(r, until) => (WHAT_LENT, *r as u8, *until),
                What::Recovered => (WHAT_RECOVERED, 0, 0),
                What::Removed => (WHAT_REMOVED, 0, 0),
                What::Reviewed => (WHAT_REVIEWED, 0, 0),
                What::HardwareOnly => (WHAT_HARDWARE_ONLY, 0, 0),
                What::NewOwner => (WHAT_NEW_OWNER, 0, 0),
                What::OwnerAsked => (WHAT_OWNER_ASKED, 0, 0),
                What::OwnerKept => (WHAT_OWNER_KEPT, 0, 0),
            };
            let less = if *admin_less { F_ADMIN_LESS } else { 0 };
            Ev { what, role, until, whom: *whom, number: *number, flags: F_BY | less, ..by(EV_CHANGED, *author) }
        }
        Event::Reloading => Ev { kind: EV_RELOADING, ..Ev::default() },
        Event::Stopped(a) => Ev { kind: EV_STOPPED, what: alarm_of(a).0, number: alarm_of(a).1, ..Ev::default() },
        Event::Resumed(n) => Ev { number: *n, ..by(EV_RESUMED, OWNER) },
        Event::Attack(Finding { kind, user, address, count }) => {
            let count = u64::try_from(*count).unwrap_or(u64::MAX);
            Ev { kind: EV_ATTACK, what: (*kind as u8).saturating_add(1), by: user.unwrap_or(0), flags: if user.is_some() { F_BY } else { 0 }, number: count, address: *address, ..Ev::default() }
        }
        Event::Named(u) => by(EV_NAMED, *u),
        Event::NameDropped { by: u, whom } => Ev { whom: *whom, ..by(EV_NAME_DROPPED, *u) },
    };
    if e.alert() {
        out.flags |= F_ALERT;
    }
    out
}
