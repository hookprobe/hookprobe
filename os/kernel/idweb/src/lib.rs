// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the sign-in page asks for, and what it is told (ADR 0092), for one customer or many. Each request becomes commands of the
//! isolated sign-in server (`hal::iamabi`), which decides; here is only who belongs to whom, and in which order.
//!
//! Safe code without a network, disk, clock, random numbers or cryptography. The kernel gives it those ([`Service`]) and does what
//! belongs to HTTP: the two cookies, `__Host-visitor` and `__Host-session`, and that a request of another site is refused.
//!
//! **Nothing waits in here.** What is not there yet, such as an answer of the database, is [`Out::Busy`], and it costs nothing: the
//! caller gives the same request again a little later, for as long as the page waits, and only then says "503". The page does not take
//! that for a "no" and asks again itself, so each request here can come any number of times.
//!
//! **A stranger hears only "refused",** and not why. Whoever has the number of a customer, 128 random bits, can find out that there is one:
//! a list that is not loaded yet is "not now" first.
//!
//! **A new account is nobody's until its first passkey is good.** Before that it is a draft in memory, a few at a time, and nothing of it
//! is written. Then [`Service::keep`] makes it last.
//!
//! What the page calls the devices with the passkeys is not kept yet, so the list of passkeys comes without names.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

pub mod crowd;
pub mod text;

use crowd::{who_goes, who_makes_room, Newcomers};
use hal::iamabi::*;
pub use hal::iamabi::Ask;
use text::{Fields, Text};

pub type Home = [u8; 16];
type Token = [u8; 32];

/// Why the sign-in server, or the kernel around it, gives no answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fail {
    /// Not now. The same again in a moment.
    Busy,
    /// There is no such customer here.
    Unknown,
    No(No),
    /// It crashed, or is not there.
    Broken,
}

/// The answer of the store to a request with this tag.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stored {
    /// Nobody has sent one.
    Nothing,
    /// On its way.
    Waits,
    /// So many bytes are in the buffer. It is handed out once.
    Here(usize),
    /// The store gave none. Said once.
    Failed,
}

/// What the kernel does for this crate.
pub trait Service {
    /// Good random numbers, or `false`.
    fn random(&mut self, out: &mut [u8; 32]) -> bool;
    /// SHA-256 over all parts.
    fn digest(&self, parts: &[&[u8]]) -> [u8; 32];
    /// Ed25519.
    fn verify(&self, key: &[u8; 32], text: &[u8], signature: &[u8; 64]) -> bool;

    /// Is this customer's list here and read? [`Fail::Busy`]: it is being fetched from now on.
    fn ready(&mut self, home: &Home) -> Result<(), Fail>;
    /// One command of `hal::iamabi` for this customer.
    fn ask(&mut self, home: &Home, cmd: u32, a: &Ask, input: &mut dyn FnMut(&mut W), out: &mut [u8]) -> Result<usize, Fail>;
    /// A new customer, only in memory: what it wants to keep and to send is kept there too, and said to be done.
    fn begin(&mut self, home: &Home, owner: &[u8; 32]) -> Result<(), Fail>;
    /// From now on it lasts: the note first, then the list from its beginning. Nothing more is said to be written before that is done.
    fn keep(&mut self, home: &Home);
    /// A draft is forgotten.
    fn forget(&mut self, home: &Home);

    /// The sign-in server says that this token is now `answer`. On record first, then the kernel's own line; `None`: neither, and the session is over.
    fn let_in(&mut self, home: &Home, a: &Ask, token: &Token, answer: &[u8]) -> Option<(u64, u8)>;
    /// Who is this, by the server and by the kernel's line? [`Fail::Busy`]: it cannot be said now.
    fn who(&mut self, home: &Home, a: &Ask, token: &Token, by_itself: bool) -> Result<(u64, u8), Fail>;
    fn sign_out(&mut self, home: &Home, a: &Ask, token: &Token);

    /// A request to the store. `false`: no room now. Tag 0: nobody waits for the answer and nobody asks again, so it should find room.
    fn send(&mut self, home: &Home, tag: u64, request: &[u8]) -> bool;
    fn stored(&mut self, tag: u64, out: &mut [u8]) -> Stored;
}

/// What the browser is told instead of an answer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Out {
    Refused,
    /// One admin alone cannot do this: a second one, or the owner key.
    ByKey,
    /// No more accounts from this network today.
    TooMany,
    /// Not ready: the caller asks the same once more.
    Busy,
    /// Somebody else's change is open, or came first. The browser hears the same as with `Busy`, but this question leads nowhere any more: the
    /// caller does not repeat it, and the person begins again.
    Later,
}
impl Out {
    pub const fn status(self) -> u16 {
        match self {
            Out::Refused => 403,
            Out::ByKey => 409,
            Out::TooMany => 429,
            Out::Busy | Out::Later => 503,
        }
    }
}
impl From<Fail> for Out {
    fn from(f: Fail) -> Out {
        match f {
            Fail::Busy | Fail::Broken | Fail::No(No { why: WHY_NOT_LOADED | WHY_BUSY, .. }) => Out::Busy,
            Fail::No(No { why: WHY_WRITING, .. } | No { why: WHY_CHANGE, detail: DETAIL_ORDER, .. }) => Out::Later,
            Fail::No(No { why: WHY_ANOTHER_WAITS, .. } | No { why: WHY_CHANGE, detail: DETAIL_OWNER_KEY, .. }) => Out::ByKey,
            Fail::Unknown | Fail::No(_) => Out::Refused,
        }
    }
}

/// What the session cookie becomes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cookie {
    Stays,
    New(Token),
    Ends,
}
type Res<T> = Result<T, Out>;

/// The number of a customer is the start of SHA-256 over this, the owner key and 16 random bytes from here.
pub const CUSTOMER: &[u8] = b"HPCUST01";
/// What the owner key signs to prove itself: this, the customer and 32 random bytes from here. It is never the start of a change.
pub const SPARE: &[u8] = b"HPSPARE1";
/// What a passkey signs to let somebody in: SHA-256 over this and 32 random bytes from here. So no change can be passed off as a sign-in.
pub const SIGN_IN: &[u8] = b"HPSIGNIN";

/// How long a question stays open, and how long a browser may go on that has shown the owner key. The same numbers as in `heqk_iam`.
pub const ANSWER: u64 = 120;
pub const BEGUN: u64 = 600;
const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
/// How long a link lets somebody in: the sign-in server allows no longer one, and for an admin it is a day.
const WEEK: u64 = 7 * DAY;
/// So many browsers may ask on behalf of one owner key at the same time.
pub const OWNER_ASKS: usize = 4;
/// Without a confirmation for so long an admin who confirms the list is a viewer until then, and has to sign in again.
const REVIEW: u64 = 90 * DAY;

pub const VISITS: usize = 128;
pub const SESSIONS: usize = 256;
/// Accounts that are being opened. Each takes a place of the sign-in server, about 70 KiB and as much again for what it was before the last call.
pub const DRAFTS: usize = 16;
/// One that is younger is put out for another one only when its network has several.
const DRAFT_SECS: u64 = 120;

const VIEWER: u8 = 1;
const RESPONDER: u8 = 3;
const ADMIN: u8 = 4;
/// Where the kind of a change stands in its bytes, and the kind "another owner key without the old one" there.
const CHANGE_KIND: usize = 80;
const KIND_ASK_OWNER: u8 = 12;
/// The longest change is shorter.
const CHANGE: usize = 512;
/// The most people of a customer, and how long the list of them is.
const PEOPLE: usize = 16;
const PERSON: usize = 17;
/// How long a page of names is, and whose name stands at which place of it.
type Names = (usize, [Option<u64>; PEOPLE * 2]);
const NO_NAMES: Names = (0, [None; PEOPLE * 2]);
/// The longest list of one person's passkeys.
const KEYS: usize = 5 * (8 + 1 + 2 + 255);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum For {
    Open,
    Spare(Home),
    SignIn,
}

/// The change that a browser was asked to approve.
#[derive(Clone, Copy)]
struct Asked {
    op: u8,
    /// By the owner key, and by no person.
    owner: bool,
    /// With `OP_NEW_OWNER`.
    key: [u8; 32],
    digest: [u8; 32],
}
/// Besides the `OP_`: somebody who was invited brings their first passkey, one more passkey, and the approval of a second admin.
const OP_FIRST_KEY: u8 = 0x81;
const OP_MORE_KEY: u8 = 0x82;
const OP_SECOND: u8 = 0x83;

/// The last approval that was accepted. The same once more gets the same answer.
#[derive(Clone, Copy)]
struct Done {
    sent: [u8; 32],
    change: [u8; 32],
}

/// What a browser is in the middle of. Each part has an end.
#[derive(Clone, Copy)]
struct Visit {
    browser: [u8; 16],
    address: [u8; 16],
    /// Goes up with each new one.
    age: u64,
    until: u64,
    question: Option<(For, [u8; 32], u64)>,
    /// The customer whose owner key it has shown, or whom it has just begun; until when; and which key that was.
    begun: Option<(Home, u64, [u8; 32])>,
    /// The customer whom its last question about a change or a new key was for.
    home: Option<Home>,
    /// Its last question is for a passkey of somebody who was invited.
    invited: bool,
    asked: Option<Asked>,
    done: Option<Done>,
    /// It has asked on behalf of this customer's owner key, as the so-manyth.
    owner: Option<(Home, u64)>,
    /// The last name that was set: what was sent.
    name: Option<[u8; 32]>,
}

/// Whose session it is.
#[derive(Clone, Copy)]
struct Session {
    /// SHA-256 of the token.
    token: [u8; 32],
    home: Home,
    browser: [u8; 16],
    age: u64,
    /// It has replaced the owner key last: the new one, and whom that key lets in.
    renewed: Option<([u8; 32], u64)>,
}

#[derive(Clone, Copy)]
struct Draft {
    home: Home,
    address: [u8; 16],
    born: u64,
}

/// One request of the page.
pub struct Request<'a, 'f> {
    /// `browser`: from the visitor's cookie, never 0.
    pub ask: &'a Ask,
    /// The name that the passkeys belong to.
    pub site: &'a str,
    pub path: &'a str,
    pub fields: &'a Fields<'f>,
    /// From the session cookie.
    pub session: Option<&'a Token>,
}

/// Everything that is remembered between two requests. About 80 KB: only for a static.
pub struct Desk {
    visits: [Option<Visit>; VISITS],
    sessions: [Option<Session>; SESSIONS],
    drafts: [Option<Draft>; DRAFTS],
    new: Newcomers,
    count: u64,
    /// For an answer of the store.
    page: [u8; IN_MAX],
}

impl Default for Desk {
    fn default() -> Self {
        Self::new()
    }
}

/// Who asks for what, in one request.
struct Now<'a, 'f> {
    a: &'a Ask,
    f: &'a Fields<'f>,
    /// The page asks by itself, and nobody has done anything.
    alone: bool,
    /// Of whoever is signed in: the token and the customer.
    me: Option<(Token, Home)>,
}

impl Now<'_, '_> {
    fn get(&self, name: &str) -> Res<&[u8]> {
        self.f.get(name).ok_or(Out::Refused)
    }
    fn array<const N: usize>(&self, name: &str) -> Res<[u8; N]> {
        self.f.array(name).ok_or(Out::Refused)
    }
    fn number(&self, name: &str) -> Res<u64> {
        self.f.number(name).ok_or(Out::Refused)
    }
    fn me(&self) -> Res<(Token, Home)> {
        self.me.ok_or(Out::Refused)
    }
    /// The passkey's answer, as the last part of an input.
    fn touch(&self) -> Res<impl Fn(&mut W) + '_> {
        let parts = [self.get("id")?, self.get("client")?, self.get("auth")?, self.get("sig")?];
        Ok(move |w: &mut W| parts.iter().for_each(|p| { w.var(p); }))
    }
    /// What was sent, for the answer to the same once more.
    fn sent(&self, s: &impl Service) -> [u8; 32] {
        let mut all = [0; 32];
        self.f.each(|part| all = s.digest(&[&all, part]));
        all
    }
}

/// What the lists say to somebody who is in.
struct People {
    list: [u8; PEOPLE * PERSON],
    len: usize,
    /// For an admin for good: since when nobody has confirmed the list.
    confirmed: Option<u64>,
}
impl People {
    fn each(&self) -> impl Iterator<Item = (u64, u8)> + '_ {
        self.list.get(..self.len).unwrap_or_default().as_chunks::<PERSON>().0.iter().filter_map(|p| {
            let mut r = R(p);
            Some((r.u64()?, r.u8()?))
        })
    }
}

/// An answer of exactly one number, or none.
fn one(b: &[u8]) -> Option<u64> {
    b.try_into().ok().map(u64::from_le_bytes)
}

/// Commands for one customer, by one browser.
struct Iam<'s, 'a, S: Service> {
    s: &'s mut S,
    home: Home,
    a: &'a Ask,
}

impl<S: Service> Iam<'_, '_, S> {
    fn ask(&mut self, cmd: u32, mut input: impl FnMut(&mut W), out: &mut [u8]) -> Res<usize> {
        Ok(self.s.ask(&self.home, cmd, self.a, &mut input, out)?)
    }
    /// An answer of 32 bytes: a question, or the digest of a change.
    fn ask32(&mut self, cmd: u32, input: impl FnMut(&mut W)) -> Res<[u8; 32]> {
        let mut out = [0; 32];
        if self.ask(cmd, input, &mut out)? == 32 { Ok(out) } else { Err(Out::Busy) }
    }
    /// Only what may be missing from an answer without harm.
    fn look(&mut self, cmd: u32, token: &Token, alone: bool, out: &mut [u8]) -> usize {
        self.ask(if alone { cmd | BY_ITSELF } else { cmd }, |w| { w.raw(token); }, out).unwrap_or(0)
    }
    fn way_back(&mut self) -> Option<u64> {
        let mut b = [0; 8];
        let n = self.ask(CMD_WAY_BACK, |_| (), &mut b).ok()?;
        one(b.get(..n)?)
    }
    /// The number of changes, and whether only hardware keys count.
    fn list(&mut self) -> Option<(u64, bool)> {
        let mut b = [0; 9];
        let n = self.ask(CMD_LIST, |_| (), &mut b).ok()?;
        let mut r = R(b.get(..n)?);
        Some((r.u64()?, r.u8()? == 1))
    }
    fn owner(&mut self) -> Option<[u8; 32]> {
        self.ask32(CMD_OWNER, |_| ()).ok()
    }
    /// Nobody, for who is no admin: the sign-in server would take note of an attempt to see them, and this is only a page.
    fn people(&mut self, token: &Token, alone: bool) -> People {
        let mut p = People { list: [0; PEOPLE * PERSON], len: 0, confirmed: None };
        let mut b = [0; 8];
        let n = self.look(CMD_CONFIRMED, token, alone, &mut b);
        p.confirmed = b.get(..n).and_then(one);
        if p.confirmed.is_some() {
            p.len = self.look(CMD_PEOPLE, token, alone, &mut p.list);
        }
        p
    }
    /// The bytes of the change that the browser is asked to approve.
    fn show(&mut self, t: &mut Text) -> Res<()> {
        let mut b = [0; CHANGE];
        let n = self.ask(CMD_ASKED, |_| (), &mut b)?;
        t.s("raw=").hex(b.get(..n).filter(|b| !b.is_empty()).ok_or(Out::Busy)?);
        Ok(())
    }
    /// Another owner key without the old one waits for a second admin: the bytes of that change.
    fn waits<'b>(&mut self, token: &Token, alone: bool, b: &'b mut [u8; 57 + CHANGE]) -> Option<&'b [u8]> {
        let n = self.look(CMD_WAITS, token, alone, b);
        b.get(57..n).filter(|raw| raw.get(CHANGE_KIND) == Some(&KIND_ASK_OWNER))
    }
    /// 0 not known, 1 not in the note yet, 2 it will be, 3 yes.
    fn written(&mut self, change: &[u8; 32]) -> Res<u8> {
        let mut b = [0];
        self.ask(CMD_WRITTEN, |w| { w.raw(change); }, &mut b)?;
        Ok(b[0])
    }
}

impl Desk {
    pub const fn new() -> Self {
        Desk { visits: [None; VISITS], sessions: [None; SESSIONS], drafts: [None; DRAFTS], new: Newcomers::new(), count: 0, page: [0; IN_MAX] }
    }

    /// Whose session is this? Only where to ask: whether it still holds says [`Service::who`].
    pub fn home(&self, s: &impl Service, token: &Token) -> Option<Home> {
        let digest = s.digest(&[token]);
        self.sessions.iter().flatten().find(|l| l.token == digest).map(|l| l.home)
    }

    /// Is this path one of ours?
    pub fn knows(path: &str) -> bool {
        matches!(
            path,
            "/ask-open" | "/open" | "/ask-spare" | "/spare" | "/ask-sign-in" | "/sign-in" | "/enter" | "/sign-out" | "/me" | "/keys" | "/ask-change" | "/name" | "/withdraw"
                | "/ask-second" | "/take-back" | "/ask-new-key" | "/new-key" | "/ask-owner" | "/approve"
        )
    }

    /// One request. With `Ok` the answer is in `t`.
    pub fn answer(&mut self, s: &mut impl Service, q: &Request, t: &mut Text) -> Res<Cookie> {
        let (a, f) = (q.ask, q.fields);
        // Without the time no link and no list can be checked, and the owner's own way to the device does not lead through here.
        if a.clock == 0 {
            return Err(Out::Busy);
        }
        self.tidy(s, a.up);
        let me = q.session.and_then(|token| Some((*token, self.home(s, token)?)));
        let now = Now { a, f, alone: f.has("alone"), me };
        let r = self.route(s, &now, q.site, q.path, t);
        if r.is_err() {
            t.clear();
        }
        r.and_then(|c| t.len().map(|_| c).ok_or(Out::Refused))
    }

    fn tidy(&mut self, s: &mut impl Service, up: u64) {
        for v in &mut self.visits {
            v.take_if(|v| up >= v.until);
        }
        for d in &mut self.drafts {
            if let Some(d) = d.take_if(|d| up >= d.born.saturating_add(HOUR)) {
                s.forget(&d.home);
            }
        }
    }

    /// What this browser is in the middle of. A new one gets a place, if need be that of somebody from where most of them come.
    fn visit(&mut self, a: &Ask) -> Res<&mut Visit> {
        let there = self.visits.iter().position(|v| v.as_ref().is_some_and(|v| v.browser == a.browser));
        let at = there.or(self.visits.iter().position(Option::is_none)).or_else(|| who_goes(self.visits.iter().enumerate().filter_map(|(i, v)| v.as_ref().map(|v| (i, v.address, v.age)))));
        self.count = self.count.saturating_add(1);
        let place = self.visits.get_mut(at.ok_or(Out::Busy)?).ok_or(Out::Busy)?;
        if there.is_none() {
            *place = Some(Visit {
                browser: a.browser, address: a.address, age: self.count, until: 0, question: None, begun: None, home: None, invited: false, asked: None, done: None, owner: None, name: None,
            });
        }
        let v = place.as_mut().ok_or(Out::Busy)?;
        v.until = a.up.saturating_add(BEGUN);
        Ok(v)
    }

    /// 32 random bytes as a question for this browser.
    fn question(&mut self, s: &mut impl Service, a: &Ask, what: For) -> Res<[u8; 32]> {
        let mut r = [0; 32];
        if !s.random(&mut r) {
            return Err(Out::Busy);
        }
        self.visit(a)?.question = Some((what, r, a.up.saturating_add(ANSWER)));
        Ok(r)
    }

    /// The question that is open. It is used up with [`Self::used`], once nothing has to be waited for.
    fn open_question(&mut self, a: &Ask) -> Res<(For, [u8; 32])> {
        self.visit(a)?.question.filter(|q| a.up < q.2).map(|q| (q.0, q.1)).ok_or(Out::Refused)
    }
    fn used(&mut self, a: &Ask) -> Res<()> {
        self.visit(a)?.question = None;
        Ok(())
    }

    fn route(&mut self, s: &mut impl Service, now: &Now, site: &str, path: &str, t: &mut Text) -> Res<Cookie> {
        let (a, f) = (now.a, now.f);
        match path {
            // ---- before it is known whose customer this is
            "/ask-open" => {
                let r = self.question(s, a, For::Open)?;
                t.s("random=").hex(r.first_chunk::<16>().ok_or(Out::Refused)?).s("\nsite=").s(site);
                return Ok(Cookie::Stays);
            }
            "/open" => {
                let (For::Open, r) = self.open_question(a)? else { return Err(Out::Refused) };
                let owner: [u8; 32] = now.array("owner")?;
                // Is there room today? Asked before they make a passkey, and counted once they have one.
                if !self.new.may(&a.address, a.up) {
                    return Err(Out::TooMany);
                }
                let number = s.digest(&[CUSTOMER, &owner, r.first_chunk::<16>().ok_or(Out::Refused)?]);
                let home: Home = *number.first_chunk().ok_or(Out::Refused)?;
                let at = self.place_for_a_draft(s, a)?;
                s.begin(&home, &owner)?;
                if let Some(d) = self.drafts.get_mut(at) {
                    *d = Some(Draft { home, address: a.address, born: a.up });
                }
                self.used(a)?;
                self.visit(a)?.begun = Some((home, a.up.saturating_add(BEGUN), owner));
                t.s("customer=").hex(&home);
                return Ok(Cookie::Stays);
            }
            "/ask-spare" => {
                let r = self.question(s, a, For::Spare(now.array("customer")?))?;
                t.s("challenge=").hex(&r);
                return Ok(Cookie::Stays);
            }
            "/spare" => {
                let (For::Spare(home), r) = self.open_question(a)? else { return Err(Out::Refused) };
                s.ready(&home)?;
                let mut iam = Iam { s, home, a };
                let (owner, back, (_, hardware)) = (iam.owner().ok_or(Out::Busy)?, iam.way_back().ok_or(Out::Busy)?, iam.list().ok_or(Out::Busy)?);
                self.used(a)?;
                let mut text = [0; 8 + 16 + 32];
                let mut w = W::new(&mut text);
                w.raw(SPARE).raw(&home).raw(&r);
                if w.len() != Some(text.len()) || !s.verify(&owner, &text, &now.array("owner")?) {
                    return Err(Out::Refused);
                }
                self.visit(a)?.begun = Some((home, a.up.saturating_add(BEGUN), owner));
                t.s("user=").num(back).s(if hardware { "\nhardware=1" } else { "" });
                return Ok(Cookie::Stays);
            }
            // What was begun stays: when the answer to the last step got lost, the page finds out here whether it was done.
            "/ask-sign-in" => {
                let r = self.question(s, a, For::SignIn)?;
                t.s("random=").hex(&r).s("\nsite=").s(site);
                return Ok(Cookie::Stays);
            }
            "/sign-in" => {
                let (For::SignIn, r) = self.open_question(a)? else { return Err(Out::Refused) };
                // only to find the customer: the passkey has to be in their list
                let home: Home = *now.get("who")?.first_chunk().ok_or(Out::Refused)?;
                s.ready(&home)?;
                let mut token = [0; 32];
                if !s.random(&mut token) {
                    return Err(Out::Busy);
                }
                let challenge = s.digest(&[SIGN_IN, &r]);
                let mut who = [0; WHO_LEN];
                let mut iam = Iam { s, home, a };
                let said = now.touch().and_then(|touch| {
                    if iam.ask32(CMD_ASK_SIGN_IN, |w| { w.raw(&challenge); })? != challenge {
                        return Err(Out::Refused);
                    }
                    iam.ask(CMD_SIGN_IN, |w| touch(w.raw(&token)), &mut who)
                });
                // one try for each question; "not now" was none
                if said != Err(Out::Busy) {
                    self.used(a)?;
                }
                said?;
                return self.let_in(s, now, home, token, &who, t);
            }
            // whoever has just enrolled is in with the touch that has confirmed it
            "/enter" => {
                let v = *self.visit(a)?;
                let (home, done) = v.home.zip(v.done).ok_or(Out::Refused)?;
                s.ready(&home)?;
                let mut iam = Iam { s, home, a };
                match iam.written(&done.change)? {
                    3 => {}
                    0 => return Err(Out::Refused),
                    _ => return Err(Out::Busy),
                }
                let mut token = [0; 32];
                if !iam.s.random(&mut token) {
                    return Err(Out::Busy);
                }
                let (sig, mut who) = (now.get("sig")?, [0; WHO_LEN]);
                iam.ask(CMD_ENTER, |w| { w.raw(&token).var(sig); }, &mut who)?;
                return self.let_in(s, now, home, token, &who, t);
            }
            "/sign-out" => {
                // whoever is out already is out
                if let Some((token, home)) = now.me {
                    self.end(s, a, &home, &token);
                }
                return Ok(Cookie::Ends);
            }
            _ if !Self::knows(path) => return Err(Out::Refused),
            _ => {}
        }

        // ---- one customer: the one this browser has begun or got back into, that of its last question, or that of its session
        let v = *self.visit(a)?;
        let shown = v.begun.filter(|b| a.up < b.1).map(|b| (b.0, b.2));
        let by_owner = path == "/ask-owner" || path == "/ask-new-key" && f.has("user") && !f.has("customer");
        let home = match path {
            _ if by_owner => shown.ok_or(Out::Refused)?.0,
            // somebody who was invited: the link says to whom they belong
            "/ask-new-key" if f.has("customer") => now.array("customer")?,
            "/new-key" | "/approve" | "/withdraw" => v.home.ok_or(Out::Refused)?,
            _ => now.me()?.1,
        };
        s.ready(&home)?;
        // Is the session still one, and whose? Each request by somebody who is signed in begins with that.
        let inside = now.me.filter(|m| m.1 == home);
        let person = match inside {
            Some((token, _)) => match s.who(&home, a, &token, now.alone) {
                Ok(p) => Some((token, p)),
                Err(Fail::Busy) => return Err(Out::Busy),
                Err(_) => {
                    self.drop_session(s, &token);
                    None
                }
            },
            None => None,
        };
        let me = || person.ok_or(Out::Refused);
        let mut iam = Iam { s, home, a };
        // Only with the key that counts now. It may have been replaced since they have shown it.
        if by_owner && iam.owner().ok_or(Out::Busy)? != shown.ok_or(Out::Refused)?.1 {
            return Err(Out::Refused);
        }
        if path != "/me" {
            self.visit(a)?.home = Some(home);
        }
        match path {
            "/me" => {
                let (token, (user, role)) = me()?;
                t.s("user=").num(user).s(" role=").num(role.into()).s(" customer=").hex(&home);
                let people = iam.people(&token, now.alone);
                confirmed(t, a, people.confirmed);
                self.news(&mut iam, &token, role, &people, now.alone, t);
            }
            // Their own keys, and for an admin who has access.
            "/keys" => {
                let (token, (_, role)) = me()?;
                let people = iam.people(&token, now.alone);
                let names = if people.len == 0 { NO_NAMES } else { self.names(&mut iam, &token, &people, now.alone)? };
                t.s("changes=").hex(&iam.list().ok_or(Out::Busy)?.0.to_be_bytes()).s("\nkeys=");
                let mut b = [0; KEYS];
                let flag = if now.alone { BY_ITSELF } else { 0 };
                let n = iam.ask(CMD_KEYS | flag, |w| { w.raw(&token).u64(0); }, &mut b)?;
                let mut r = R(b.get(..n).unwrap_or_default());
                let mut first = true;
                while let Some((added, flags, id)) = key(&mut r) {
                    t.s(if first { "" } else { "," }).hex(id).s(".").hex(&added.to_be_bytes()).s(".").hex(&[(flags & KEY_COPIES != 0) as u8]).s(".");
                    first = false;
                }
                t.s("\npeople=");
                for (i, (user, role)) in people.each().enumerate() {
                    let n = iam.ask(CMD_KEYS | flag, |w| { w.raw(&token).u64(user); }, &mut b)?;
                    let (mut r, mut all, mut copies) = (R(b.get(..n).unwrap_or_default()), 0u8, 0u8);
                    while let Some((_, flags, _)) = key(&mut r) {
                        all = all.saturating_add(1);
                        copies = copies.saturating_add((flags & KEY_COPIES != 0) as u8);
                    }
                    t.s(if i == 0 { "" } else { "," }).num(user).s(".").num(role.into()).s(".").hex(&[all]).s(".").hex(&[copies]).s(".");
                    self.name_of(&mut iam, &token, user, &names, now.alone, t);
                }
                confirmed(t, a, people.confirmed);
                self.news(&mut iam, &token, role, &people, now.alone, t);
            }
            // a change by somebody who is in
            "/ask-change" => {
                let (token, (user, _)) = me()?;
                let back = iam.way_back().ok_or(Out::Busy)?;
                let free = self.free(&mut iam, &token, back);
                let (op, whom, key, link) = (now.get("op")?, now.number("user"), now.array::<32>("key"), a.clock.saturating_add(WEEK));
                let mut b = [0; 1 + 8 + 2 + 255];
                let mut w = W::new(&mut b);
                let op = match op {
                    b"remove-key" => w.u8(OP_REMOVE_KEY).u64(user).var(now.get("id")?),
                    b"review" => w.u8(OP_REVIEW),
                    b"invite" => w.u8(OP_INVITE).u8(small_role(now.get("role")?)?).raw(&key?).u64(link),
                    b"recover" => w.u8(OP_RECOVER).u64(whom?).raw(&key?).u64(link),
                    b"role" if whom? != back => w.u8(OP_ROLE).u64(whom?).u8(small_role(now.get("role")?)?),
                    // Whom the owner key lets in has it. If they were removed first, they could take over the account with it, and for 30 days
                    // nobody could ask for another one. They cannot remove themselves either: they would leave with the key.
                    b"remove-user" if free && user != back || whom? != back => w.u8(OP_REMOVE).u64(whom?),
                    // the owner key is lost: ask for another one, stop that, and let it count after 30 days
                    b"ask-owner-key" => w.u8(OP_ASK_OWNER).raw(&key?),
                    b"keep-owner-key" => w.u8(OP_KEEP_OWNER),
                    b"new-owner-key" => w.u8(OP_NEW_OWNER).raw(&key?),
                    _ => return Err(Out::Refused),
                }
                .len()
                .ok_or(Out::Refused)?;
                let op = b.get(..op).unwrap_or_default();
                let digest = iam.ask32(CMD_ASK_CHANGE, |w| { w.raw(&token).raw(op); })?;
                iam.show(t)?;
                let op = op.first().copied().unwrap_or(0);
                self.visit(a)?.asked = Some(Asked { op, owner: false, key: now.array("key").unwrap_or_default(), digest });
            }
            "/name" => self.set_name(&mut iam, now, &me()?.0)?,
            "/withdraw" => {
                iam.ask(CMD_WITHDRAW, |_| (), &mut [])?;
                let v = self.visit(a)?;
                (v.asked, v.owner) = (None, None);
            }
            // the second admin is about to agree to exactly this change
            "/ask-second" => {
                let (token, shown) = (me()?.0, now.array::<32>("digest")?);
                let digest = iam.ask32(CMD_ASK_SECOND, |w| { w.raw(&token).raw(&shown); })?;
                self.visit(a)?.asked = Some(Asked { op: OP_SECOND, owner: false, key: [0; 32], digest });
            }
            "/take-back" => {
                let token = me()?.0;
                iam.ask(CMD_TAKE_BACK, |w| { w.raw(&token); }, &mut [])?;
            }
            "/ask-new-key" => {
                let mut r = [0; 32];
                if !iam.s.random(&mut r) {
                    return Err(Out::Busy);
                }
                let invited = f.number("user");
                let (challenge, user) = match invited {
                    Some(user) => (iam.ask32(CMD_ASK_ENROL, |w| { w.u64(user).raw(&r); })?, user),
                    None => {
                        let (token, (user, _)) = me()?;
                        (iam.ask32(CMD_ASK_NEW_KEY, |w| { w.raw(&token).raw(&r); })?, user)
                    }
                };
                t.s("challenge=").hex(&challenge).s("\nkeys=");
                // the keys that this person has, so that no device replaces one of them
                if invited.is_none() {
                    let (token, mut b) = (me()?.0, [0; KEYS]);
                    let n = iam.ask(CMD_KEYS, |w| { w.raw(&token).u64(0); }, &mut b)?;
                    let mut r = R(b.get(..n).unwrap_or_default());
                    let mut first = true;
                    while let Some((.., id)) = key(&mut r) {
                        t.s(if first { "" } else { "," }).hex(id);
                        first = false;
                    }
                }
                t.s("\ncustomer=").hex(&home).s(" user=").num(user).s("\nsite=").s(site);
                let v = self.visit(a)?;
                (v.invited, v.asked) = (invited.is_some(), None);
            }
            "/new-key" => {
                let (client, made) = (now.get("client")?, now.get("attestation")?);
                let digest = iam.ask32(CMD_NEW_KEY, |w| { w.var(client).var(made); })?;
                iam.show(t)?;
                let v = self.visit(a)?;
                v.asked = Some(Asked { op: if v.invited { OP_FIRST_KEY } else { OP_MORE_KEY }, owner: false, key: [0; 32], digest });
            }
            "/ask-owner" => self.ask_owner(&mut iam, now, person.map(|p| p.0), t)?,
            "/approve" => return self.approve(&mut iam, now, person.map(|p| (p.0, p.1 .1)), t),
            _ => return Err(Out::Refused),
        }
        Ok(Cookie::Stays)
    }

    /// A change by the owner key. Whoever asks has shown it, and it is the one that counts.
    fn ask_owner<S: Service>(&mut self, iam: &mut Iam<S>, now: &Now, token: Option<Token>, t: &mut Text) -> Res<()> {
        let (a, home) = (now.a, iam.home);
        let people = token.map(|token| iam.people(&token, now.alone));
        let admin = people.as_ref().is_some_and(|p| p.confirmed.is_some());
        let whom = now.number("user");
        let was = people.as_ref().is_some_and(|p| p.each().any(|p| Ok(p.0) == whom && p.1 != ADMIN));
        // a new account has nobody yet
        let back = iam.way_back();
        let draft = self.drafts.iter().flatten().any(|d| d.home == home);
        // A new account is begun and opened at once, but a link for a second admin has to reach them. Whoever is no admin any more has a week.
        let until = a.clock.saturating_add(if was { WEEK } else if draft { HOUR } else { DAY });
        let key = now.array::<32>("key");
        let mut b = [0; 1 + 8 + 32 + 8];
        let mut w = W::new(&mut b);
        let n = match now.get("op")? {
            // The first person of a new account. Later, and for everybody else, the key alone is not enough: whoever has a copy of it
            // could quietly become one more admin. Then an admin has to be signed in here too.
            b"invite" if draft || admin => w.u8(OP_INVITE).u8(ADMIN).raw(&key?).u64(until),
            b"recover" if Some(whom?) == back || admin => w.u8(OP_RECOVER).u64(whom?).raw(&key?).u64(until),
            b"role" if admin && back.is_some_and(|back| whom != Ok(back)) => w.u8(OP_ROLE).u64(whom?).u8(ADMIN),
            b"new-owner" => w.u8(OP_NEW_OWNER).raw(&key?),
            // Nothing takes it back, so a copy of the key alone is not enough for it.
            b"hardware" if admin => w.u8(OP_HARDWARE_ONLY),
            _ => return Err(Out::Refused),
        }
        .len()
        .ok_or(Out::Refused)?;
        let op = b.get(..n).unwrap_or_default();
        let digest = iam.ask32(CMD_OWNER_CHANGE, |w| { w.raw(op); })?;
        iam.show(t)?;
        self.count = self.count.saturating_add(1);
        let count = self.count;
        let v = self.visit(a)?;
        v.asked = Some(Asked { op: op.first().copied().unwrap_or(0), owner: true, key: now.array("key").unwrap_or_default(), digest });
        v.owner = Some((home, count));
        // Each such question holds up everybody else's changes, and all of them together could keep people from signing in. The oldest one
        // goes, and never the new one. Whoever has signed in here goes last, also when their session is over since: otherwise whoever has
        // a copy of the key could keep them from replacing it.
        let asks = || self.visits.iter().flatten().filter_map(|v| v.owner.filter(|o| o.0 == home && v.browser != a.browser).map(|o| (v, o.1)));
        if asks().count() >= OWNER_ASKS {
            let inside = |v: &Visit| self.sessions.iter().flatten().any(|s| s.home == home && s.browser == v.browser);
            if let Some((browser, address)) = asks().min_by_key(|(v, n)| (inside(v), *n)).map(|(v, _)| (v.browser, v.address)) {
                self.withdraw(iam, browser, address);
            }
        }
        Ok(())
    }

    /// This browser's question about a change is taken back.
    fn withdraw<S: Service>(&mut self, iam: &mut Iam<S>, browser: [u8; 16], address: [u8; 16]) {
        let _ = iam.s.ask(&iam.home, CMD_WITHDRAW, &Ask { browser, address, ..*iam.a }, &mut |_| (), &mut []);
        if let Some(v) = self.visits.iter_mut().flatten().find(|v| v.browser == browser) {
            (v.owner, v.asked) = (None, None);
        }
    }

    fn approve<S: Service>(&mut self, iam: &mut Iam<S>, now: &Now, inside: Option<(Token, u8)>, t: &mut Text) -> Res<Cookie> {
        const WAITS: &str = "waits=1";
        let (a, home) = (now.a, iam.home);
        let sent = now.sent(iam.s); // whether a person or the page asks again, it is the same request
        let v = *self.visit(a)?;
        if let Some(done) = v.done.filter(|d| d.sent == sent) {
            let mut b = [0; 57 + CHANGE];
            if inside.filter(|i| i.1 == ADMIN).is_some_and(|i| iam.waits(&i.0, now.alone, &mut b).is_some_and(|raw| iam.s.digest(&[raw]) == done.change)) {
                t.s(WAITS);
                return Ok(Cookie::Stays);
            }
            return Self::is_done(iam, done);
        }
        // What was asked for decides which proof it needs, and not what the request brings along.
        let asked = v.asked.ok_or(Out::Refused)?;
        let touch = now.touch();
        let sig = |name: &str| now.array::<64>(name);
        // the largest input: two signatures and a touch
        let out = &mut [0; 33];
        let cmd = CMD_APPROVE;
        let mut with = |iam: &mut Iam<S>, cmd: u32, head: &[&[u8]], touch: Option<&dyn Fn(&mut W)>| {
            iam.ask(cmd, |w| {
                for part in head {
                    w.raw(part);
                }
                if let Some(touch) = touch {
                    touch(w);
                }
            }, out)
        };
        // Whoever was late with the list was only a viewer, so that session ends as soon as they have confirmed it.
        let late = asked.op == OP_REVIEW && inside.is_some_and(|i| iam.people(&i.0, now.alone).confirmed.is_some_and(|c| a.clock.saturating_sub(c) >= REVIEW));
        // without the old key, whoever has asked for the new one has it, and not whoever lets it count
        let renews = asked.op == OP_NEW_OWNER && inside.is_some_and(|i| asked.owner || self.asked_by_me(iam, &i.0));
        // A draft counts as an account from here on, if there is still room for one.
        let draft = self.drafts.iter().position(|d| d.as_ref().is_some_and(|d| d.home == home)).filter(|_| asked.op == OP_FIRST_KEY);
        if draft.is_some() && !self.new.may(&a.address, a.up) {
            return Err(Out::TooMany);
        }
        match (asked.op, asked.owner) {
            (OP_SECOND, _) => with(iam, CMD_APPROVE_SECOND, &[], Some(&touch?))?,
            (OP_NEW_OWNER, true) => with(iam, cmd, &[&[PROOF_NEW_OWNER], &sig("owner")?, &sig("new")?], Some(&touch?))?,
            (_, true) => with(iam, cmd, &[&[PROOF_OWNER], &sig("owner")?], None)?,
            (OP_NEW_OWNER, _) => with(iam, cmd, &[&[PROOF_ENROL], &sig("new")?], Some(&touch?))?, // the old one is lost
            (OP_FIRST_KEY, _) => with(iam, cmd, &[&[PROOF_ENROL], &sig("invitation")?], Some(&touch?))?,
            _ => with(iam, cmd, &[&[PROOF_TOUCH]], Some(&touch?))?,
        };
        let [second, change @ ..] = *out;
        if second == 1 {
            if asked.op == OP_ASK_OWNER {
                let v = self.visit(a)?;
                (v.done, v.asked) = (Some(Done { sent, change: asked.digest }), None);
                t.s(WAITS);
                return Ok(Cookie::Stays);
            }
            // no page shows it to a second admin yet
            if let Some((token, _)) = inside {
                let _ = iam.ask(CMD_TAKE_BACK, |w| { w.raw(&token); }, &mut []);
            }
            return Err(Out::ByKey);
        }
        // The passkey is good. Nothing of a new customer was written before this point; now all of it is.
        if let Some(place) = draft.and_then(|at| self.drafts.get_mut(at)) {
            *place = None;
            self.new.come(&a.address, a.up);
            iam.s.keep(&home);
        }
        if let Some((token, _)) = inside.filter(|_| late) {
            self.end(iam.s, a, &home, &token);
        }
        let done = Done { sent, change };
        let v = self.visit(a)?;
        (v.done, v.asked, v.owner) = (Some(done), None, None);
        if let Some((token, _)) = inside.filter(|_| renews) {
            let (digest, back) = (iam.s.digest(&[&token]), iam.way_back().unwrap_or(0));
            if let Some(l) = self.sessions.iter_mut().flatten().find(|l| l.token == digest) {
                l.renewed = Some((asked.key, back));
            }
        }
        // whoever has asked with the key from before holds nobody up any more
        if asked.op == OP_NEW_OWNER {
            while let Some((browser, address)) = self.visits.iter().flatten().find(|v| v.owner.is_some_and(|o| o.0 == home)).map(|v| (v.browser, v.address)) {
                self.withdraw(iam, browser, address);
            }
        }
        Self::is_done(iam, done)
    }

    /// Is this change written, and on record?
    fn is_done<S: Service>(iam: &mut Iam<S>, done: Done) -> Res<Cookie> {
        match iam.written(&done.change)? {
            3 => {}
            0 => return Err(Out::Refused),
            _ => return Err(Out::Busy),
        }
        Ok(Cookie::Stays)
    }

    /// Has this person asked for the owner key that is about to count?
    fn asked_by_me<S: Service>(&self, iam: &mut Iam<S>, token: &Token) -> bool {
        let (mut b, mut who) = ([0; 64], [0; WHO_LEN]);
        let (n, m) = (iam.look(CMD_OWNER_ASKED, token, true, &mut b), iam.look(CMD_WHO, token, true, &mut who));
        n == 64 && m == WHO_LEN && b.first_chunk::<8>() == who.first_chunk::<8>()
    }

    /// Has this session replaced the owner key that counts now, while it let in the same person as now? Then they have it only if this admin has
    /// given it to them.
    fn free<S: Service>(&self, iam: &mut Iam<S>, token: &Token, back: u64) -> bool {
        let digest = iam.s.digest(&[token]);
        let renewed = self.sessions.iter().flatten().find(|l| l.token == digest).and_then(|l| l.renewed);
        renewed.is_some_and(|(key, was)| was == back && iam.owner() == Some(key))
    }

    /// What stands above every page as long as somebody asks for a new owner key: who, when, for how long now, and the key. Everybody sees it.
    fn news<S: Service>(&self, iam: &mut Iam<S>, token: &Token, role: u8, people: &People, alone: bool, t: &mut Text) {
        let (mut b, mut raw) = ([0; 64], [0; 57 + CHANGE]);
        let n = iam.look(CMD_OWNER_ASKED, token, alone, &mut b);
        let mut r = R(b.get(..n).unwrap_or_default());
        if let (Some(by), Some(at), Some(_), Some(_), Some(key)) = (r.u64(), r.u64(), r.u64(), r.u64(), r.arr::<32>()) {
            t.s("\nasked=").num(by).s(".").hex(&at.to_be_bytes()).s(".").hex(&iam.a.clock.saturating_sub(at).to_be_bytes()).s(".").hex(&key);
        } else if role == ADMIN {
            // for anybody else the sign-in server would take note of an attempt
            if let Some(raw) = iam.waits(token, alone, &mut raw) {
                t.s("\nwaits=").hex(raw);
            }
        }
        // An admin also hears whom the owner key lets in, and whether that person has only an old one now.
        if let (Some(_), Some(back)) = (people.confirmed, iam.way_back()) {
            t.s("\nback=").num(back);
            if self.free(iam, token, back) {
                t.s("\nrenewed=1");
            }
            if iam.list().is_some_and(|l| l.1) {
                t.s("\nhardware=1");
            }
        }
    }

    /// The names of everybody, for whoever may see the list of people: they are in `self.page` then, and here is whose stands where.
    fn names<S: Service>(&mut self, iam: &mut Iam<S>, token: &Token, people: &People, alone: bool) -> Res<Names> {
        let flag = if alone { BY_ITSELF } else { 0 };
        let digest = iam.s.digest(&[b"names", &iam.home, token]);
        let tag = digest.first_chunk().map_or(1, |b| u64::from_le_bytes(*b)).max(1);
        let mut b = [0; 64];
        let n = match iam.s.stored(tag, &mut self.page) {
            Stored::Nothing => {
                let n = iam.ask(CMD_ASK_NAMES | flag, |w| { w.raw(token).u64(0); }, &mut b)?;
                iam.s.send(&iam.home, tag, b.get(..n).unwrap_or_default());
                return Err(Out::Busy);
            }
            Stored::Waits => return Err(Out::Busy),
            Stored::Failed => return Ok(NO_NAMES),
            Stored::Here(n) => n,
        };
        // Whoever was removed takes their name with them. Here, so that it also goes when the store did not answer at the time, or got the name late.
        // One pass: each question is a call of the sign-in server with the whole page.
        let mut whose = [None; PEOPLE * 2];
        for (at, place) in (0u16..).zip(&mut whose) {
            let Some((user, _)) = self.name(iam, token, at, n, alone, &mut [0; 1 + 8 + 512]) else { break };
            *place = user;
            let Some(user) = user else { continue };
            if !alone && !people.each().any(|p| p.0 == user) {
                if let Ok(n) = iam.ask(CMD_DROP_NAME, |w| { w.raw(token).u64(user); }, &mut b) {
                    iam.s.send(&iam.home, 0, b.get(..n).unwrap_or_default());
                }
            }
        }
        Ok((n, whose))
    }

    /// The `at`th name of the page. `None`: there are no more. `Some(None, _)`: that one is not good.
    fn name<'b, S: Service>(&self, iam: &mut Iam<S>, token: &Token, at: u16, n: usize, alone: bool, b: &'b mut [u8; 1 + 8 + 512]) -> Option<(Option<u64>, &'b [u8])> {
        let page = self.page.get(..n)?;
        let len = iam.ask(if alone { CMD_NAME | BY_ITSELF } else { CMD_NAME }, |w| { w.raw(token).u64(0).raw(&at.to_le_bytes()).var(page); }, b).ok()?;
        let mut r = R(b.get(..len)?);
        match r.u8()? {
            ITEM_NONE | ITEM_NO_PAGE => None,
            ITEM_GOOD => Some((Some(r.u64()?), r.0)),
            _ => Some((None, &[])),
        }
    }

    fn name_of<S: Service>(&self, iam: &mut Iam<S>, token: &Token, user: u64, (n, whose): &Names, alone: bool, t: &mut Text) {
        let Some(at) = whose.iter().position(|w| *w == Some(user)).and_then(|at| u16::try_from(at).ok()) else { return };
        if let Some((Some(of), name)) = self.name(iam, token, at, *n, alone, &mut [0; 1 + 8 + 512]) {
            if of == user {
                t.hex(name);
            }
        }
    }

    /// Their own name. It is set when the store has it.
    fn set_name<S: Service>(&mut self, iam: &mut Iam<S>, now: &Now, token: &Token) -> Res<()> {
        let sent = iam.s.digest(&[b"name", token, now.get("name")?]);
        let tag = sent.first_chunk().map_or(1, |b| u64::from_le_bytes(*b)).max(1);
        match iam.s.stored(tag, &mut self.page) {
            Stored::Waits => Err(Out::Busy),
            Stored::Here(_) => {
                self.visit(now.a)?.name = Some(sent);
                Ok(())
            }
            Stored::Failed => Err(Out::Busy),
            Stored::Nothing if self.visit(now.a)?.name == Some(sent) => Ok(()),
            Stored::Nothing => {
                self.send_name(iam, token, now.get("name")?, tag)?;
                Err(Out::Busy)
            }
        }
    }

    fn send_name<S: Service>(&self, iam: &mut Iam<S>, token: &Token, name: &[u8], tag: u64) -> Res<()> {
        let mut b = [0; 1024];
        let n = iam.ask(CMD_SET_NAME, |w| { w.raw(token).var(name); }, &mut b)?;
        if iam.s.send(&iam.home, tag, b.get(..n).unwrap_or_default()) { Ok(()) } else { Err(Out::Busy) }
    }

    /// A new session, and what the page is told about it.
    fn let_in(&mut self, s: &mut impl Service, now: &Now, home: Home, token: Token, who: &[u8], t: &mut Text) -> Res<Cookie> {
        let a = now.a;
        // on record first, and only then does the browser get it
        let (user, role) = s.let_in(&home, a, &token, who).ok_or(Out::Refused)?;
        if let Some(v) = self.visits.iter_mut().find(|v| v.as_ref().is_some_and(|v| v.browser == a.browser)) {
            *v = None;
        }
        // the session that this browser had before ends
        if let Some((old, before)) = now.me {
            self.end(s, a, &before, &old);
        }
        self.count = self.count.saturating_add(1);
        let line = Session { token: s.digest(&[&token]), home, browser: a.browser, age: self.count, renewed: None };
        let at = self.sessions.iter().position(Option::is_none).or_else(|| self.longest_line());
        match at.and_then(|at| self.sessions.get_mut(at)) {
            Some(place) => *place = Some(line),
            None => return Err(Out::Busy),
        }
        let mut iam = Iam { s, home, a };
        // whoever comes in with a link says who they are; a name that does not fit does not keep them out
        if let Ok(name) = now.get("called") {
            let _ = self.send_name(&mut iam, &token, name, 0);
        }
        t.s("user=").num(user).s(" role=").num(role.into()).s(" customer=").hex(&home).s(" name=");
        let people = iam.people(&token, false);
        confirmed(t, a, people.confirmed);
        self.news(&mut iam, &token, role, &people, false, t);
        Ok(Cookie::New(token))
    }

    /// Whose session goes when there is no room: of the customer with the most of them, the oldest. The kernel keeps its line, so it ends there by itself.
    fn longest_line(&self) -> Option<usize> {
        let all = || self.sessions.iter().enumerate().filter_map(|(i, l)| l.as_ref().map(|l| (i, l)));
        let count = |home: &Home| all().filter(|(_, l)| l.home == *home).count();
        let most = all().max_by_key(|(_, l)| (count(&l.home), core::cmp::Reverse(l.age)))?.1.home;
        all().filter(|(_, l)| l.home == most).min_by_key(|(_, l)| l.age).map(|(i, _)| i)
    }

    /// A place for one more new account: a free one, or that of somebody else ([`who_makes_room`]).
    fn place_for_a_draft(&mut self, s: &mut impl Service, a: &Ask) -> Res<usize> {
        // one browser opens one at a time
        let mine = self.visit(a)?.begun.map(|b| b.0);
        if let Some((i, d)) = self.drafts.iter_mut().enumerate().find(|(_, d)| d.as_ref().is_some_and(|d| Some(d.home) == mine)) {
            if let Some(d) = d.take() {
                s.forget(&d.home);
            }
            return Ok(i);
        }
        if let Some(i) = self.drafts.iter().position(Option::is_none) {
            return Ok(i);
        }
        let all = self.drafts.iter().enumerate().filter_map(|(i, d)| d.as_ref().map(|d| (i, d.address, d.born)));
        let i = who_makes_room(all, &a.address, |born| a.up >= born.saturating_add(DRAFT_SECS)).ok_or(Out::Busy)?;
        if let Some(d) = self.drafts.get_mut(i).and_then(Option::take) {
            s.forget(&d.home);
        }
        Ok(i)
    }

    fn drop_session(&mut self, s: &impl Service, token: &Token) {
        let digest = s.digest(&[token]);
        for l in &mut self.sessions {
            l.take_if(|l| l.token == digest);
        }
    }

    fn end(&mut self, s: &mut impl Service, a: &Ask, home: &Home, token: &Token) {
        self.drop_session(s, token);
        s.sign_out(home, a, token);
    }
}

/// What somebody new may do. An admin takes the owner key too, so that role is not among these.
fn small_role(b: &[u8]) -> Res<u8> {
    match b {
        [role @ VIEWER..=RESPONDER] => Ok(*role),
        _ => Err(Out::Refused),
    }
}

/// For an admin: for how long nobody has confirmed the list.
fn confirmed(t: &mut Text, a: &Ask, since: Option<u64>) {
    if let Some(since) = since {
        t.s("\nconfirmed=").hex(&a.clock.saturating_sub(since).to_be_bytes());
    }
}

/// The next passkey of a list: when it was added, its flags, its id.
fn key<'b>(r: &mut R<'b>) -> Option<(u64, u8, &'b [u8])> {
    Some((r.u64()?, r.u8()?, r.var()?))
}
