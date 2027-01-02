// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Messages from the form of a public website (ADR 0097 A2, feature `visitors`): from a visitor's connection to the disk, and from there to
//! the owner. What a message may be, how many there may be, how they are closed and when they are deleted, is in the crate `inbox`.
//!
//! - **A form comes in** ([`comes`], [`piece`], [`whole`]; the connections are in `mcserve/doors.rs`). It is read by a program that is started for
//!   this one form and ended after it (`el0-form`). The kernel checks again what that says, closes the message and writes it.
//! - **The owner reads**, with the owner key and for one session: `POST /api/messages/open` has the key stretched ([`open_ready`], as at the
//!   sign-in) and opens the private half. It goes from the memory after [`UNUSED_MS`], with the session, and with another owner key.
//! - `GET /api/messages` is the list (times only), `GET /api/messages/one?id=` one message, `POST /api/messages/answered|delete|close`.
//!
//! **Memory.** The kernel's heap never gives anything back. So everything here that takes memory for a moment does it in [`heap::job_scope`], and
//! only the list of the places is taken for good, once.
use crate::actionapi::{change, own_page, Ctx};
use crate::apps::{self, Answer as Ran};
use crate::clouddisk::{self, Place};
use crate::heap;
use crate::httpreq::form_get;
use crate::mcauth::Auth;
use crate::mcstate::JsonBuf;
use core::net::IpAddr;
use hal::{appabi as abi, stretch::ITER_NEW, wpaauth::wipe};
use heqk_site::form::{Became, FORM_MAX};
use inbox::door::{Places, Starts};
use inbox::keys::{Keeper, Lock, Opened, State as Key, KEY_BLOCKS};
use inbox::{Answer, Answered, BadStore, Done, Field, Inbox, Opening, Said, Time, Why, FORM, MOST};

const _: () = assert!(FORM_MAX == FORM);
/// Forms that come in at the same time.
const SEATS: usize = 4;
/// A torn write hurts a page of 4 KiB at most.
const APART: u32 = 8;
/// Places that are looked at in one turn, when the store is read at the start.
const LOOKS: usize = 32;
/// So long the private half stays in memory without being used.
const UNUSED_MS: u64 = 15 * 60 * 1000;
const TIDY_MS: i64 = 60_000;
/// Messages in one answer of the list.
const PAGE: usize = 50;
/// Messages that one request may delete.
const AT_ONCE: usize = 10;

pub const WRONG: &str = "re-authentication failed";
pub const NOT_OPEN: &str = "the messages are not open: type the owner key";
pub const NO_SUCH: &str = "no such message";
pub const NOT_HERE: &str = "this machine has no place for messages";
pub const DISK: &str = "the disk did not answer";
pub const OTHER_KEY: &str = "the messages are closed with another owner key: type the former one too, or begin anew without them";
pub const DAMAGED: &str = "the key of the messages is damaged, and they cannot be opened any more: begin anew without them";
const LATE: &str = "the key was not ready: nothing was changed, try again";
const TAKEN: &str = "the messages are being opened somewhere else: try again in a moment";
const NO_RANDOM: &str = "no random numbers: nothing was changed";

enum Store {
    New,
    Opening(Opening<Place>),
    Ready(Inbox<Place>),
    /// Why there is none, in this start.
    None(&'static str),
}

/// What the key that is being stretched is for.
enum Step {
    /// The owner key, against the lock with this number.
    Open(usize),
    /// The former owner key, the same.
    Former(usize),
    /// The owner key, for a new pair.
    Make,
    /// The owner key, to close with it what the former one has opened.
    Close(Opened),
}

struct Asking {
    who: usize,
    session: [u8; 16],
    body: [u8; 32],
    lock: Lock,
    step: Step,
}

struct State {
    store: Store,
    keeper: Option<Keeper<Place>>,
    asking: Option<Asking>,
    answer: Option<Result<(), &'static str>>,
    opened: Option<(Opened, [u8; 16], u64)>,
    /// Messages of a key pair that was given up may be there: nobody can read them any more, and they go. Until that is done no form is taken.
    /// So at each start, and whenever a new pair was begun, also if that did not work to the end.
    lost: bool,
    seats: Places<SEATS>,
    /// Who sends there, as the proxy says ([`heqk_site::visitor`]). Only counted, for the limits of one sender. `None`: only those for all together hold.
    from: [Option<IpAddr>; SEATS],
    got: [usize; SEATS],
    starts: Starts,
    tidied: i64,
}

static mut STATE: State = State {
    store: Store::New,
    keeper: None,
    asking: None,
    answer: None,
    opened: None,
    lost: false,
    seats: Places::new(),
    from: [None; SEATS],
    got: [0; SEATS],
    starts: Starts::new(),
    tidied: 0,
};
static mut FORMS: [[u8; FORM]; SEATS] = [[0; FORM]; SEATS];

fn state() -> &'static mut State {
    // SAFETY: core 0 only, and no function here calls another one that takes it
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}
fn form(k: usize) -> &'static mut [u8; FORM] {
    // SAFETY: as `state`
    unsafe { &mut *core::ptr::addr_of_mut!(FORMS[k]) }
}

/// Work that takes memory for a moment. Whatever a message left there is wiped.
fn work<T>(f: impl FnOnce() -> T) -> T {
    let out = heap::job_scope(f);
    heap::wipe_arena();
    out
}

fn time(now: i64, clock: Option<u64>) -> Time {
    Time { up: now.max(0) as u64 / 1000, clock }
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut out = [0; N];
    fill(&mut out).then_some(out)
}
fn fill(out: &mut [u8]) -> bool {
    out.chunks_mut(32).all(|to| {
        let mut r = [0; 32];
        let ok = clouddisk::random(&mut r);
        to.copy_from_slice(&r[..to.len()]);
        wipe(&mut r);
        ok
    })
}

// ---- a form comes in ----

/// Visitor `g` has sent the head of a form. Without a seat what follows is thrown away, and [`whole`] says so.
pub fn comes(g: usize, now: i64, from: Option<IpAddr>) {
    let s = state();
    if let Some(k) = s.seats.take(g, from, now.max(0) as u64) {
        s.from[k] = from;
        wipe(&mut form(k)[..]);
        s.got[k] = 0;
    }
}

pub fn piece(g: usize, bytes: &[u8]) {
    let s = state();
    let Some(k) = s.seats.of(g) else { return };
    if let Some(to) = form(k).get_mut(s.got[k]..s.got[k] + bytes.len()) {
        to.copy_from_slice(bytes);
        s.got[k] += bytes.len();
    }
}

/// The form is there, or its visitor is gone: the seat is free, and nothing of it is left.
pub fn gone(g: usize) {
    if let Some(k) = state().seats.free(g) {
        wipe(&mut form(k)[..]);
        state().from[k] = None;
    }
}

/// All of it has come: what became of it, for the visitor. `clock`: seconds since 1970, if the clock is set.
pub fn whole(g: usize, now: i64, clock: Option<u64>) -> Became {
    let s = state();
    let became = match s.seats.of(g) {
        None => Became::Later("busy"),
        Some(k) => s.take(&form(k)[..s.got[k]], s.from[k], time(now, clock), now),
    };
    gone(g);
    became
}

impl State {
    fn take(&mut self, form: &[u8], from: Option<IpAddr>, time: Time, now: i64) -> Became {
        let busy = Became::Later("busy");
        let (Store::Ready(inbox), Some(keeper), false) = (&mut self.store, self.keeper.as_mut(), self.lost) else {
            return if let Store::None(_) = self.store { Became::Later("off") } else { busy };
        };
        // asked first: without a key nobody's form has to be read
        if !matches!(work(|| keeper.state()), Key::Ready) {
            return Became::Later("off");
        }
        if !self.starts.one(from, now.max(0) as u64) {
            return busy;
        }
        static mut SAID: [u8; MOST + 1] = [0; MOST + 1];
        // SAFETY: as `state`; only here
        let room = unsafe { &mut *core::ptr::addr_of_mut!(SAID) };
        let said = read(form, room);
        let became = match said {
            None => busy,
            Some(n) => work(|| {
                let Some(said) = Said::take(&room[..n]) else {
                    kprint!(" [FORM] the reader said something that no form can say\n");
                    return busy;
                };
                let (Some(r), Some(mut seal)) = (random(), keeper.closing(|r| fill(r))) else { return busy };
                match inbox.accept(&said, from, time, u32::from_le_bytes(r), &mut seal) {
                    Answer::Thanks => Became::Sent,
                    Answer::TryAgain(field) => Became::Again(match field {
                        Field::Long => "long",
                        Field::Form => "form",
                        Field::Name => "name",
                        Field::Email => "email",
                        Field::Topic => "topic",
                        Field::Message => "message",
                    }),
                    Answer::Busy(Why::Sender | Why::Everybody) => Became::Later("limit"),
                    Answer::Busy(Why::Full) => Became::Later("full"),
                    Answer::Busy(Why::Failed) => {
                        kprint!(" [FORM] a message could not be written\n");
                        busy
                    }
                }
            }),
        };
        wipe(room);
        became
    }
}

/// What the program says about this form, in a process of its own.
fn read(form: &[u8], out: &mut [u8; MOST + 1]) -> Option<usize> {
    let mut p = apps::form_reader().map_err(|why| kprint!(" [FORM] the reader did not start: {:?}\n", why)).ok()?;
    let said = match p.call(abi::CMD_PAGE, form) {
        Ran::Out { bytes, more: false } if (1..=out.len()).contains(&bytes) => Some(p.output(0, &mut out[..bytes])),
        _ => {
            kprint!(" [FORM] the reader gave no answer\n");
            None
        }
    };
    if !p.end() {
        kprint!(" [FORM] WARNING a reader could not be ended: its memory is lost until the next start\n");
        p.give_up();
    }
    said
}

// ---- at each turn ----

/// One turn of the serve loop: the store is read at the start, a piece at a time; what is too old goes; a private half that nobody uses goes.
pub fn turn(now: i64, clock: Option<u64>, auth: &Auth) {
    let (s, now_ms) = (state(), now.max(0) as u64);
    if s.opened.as_ref().is_some_and(|(_, session, used)| now_ms.saturating_sub(*used) > UNUSED_MS || !auth.alive(session, now_ms)) {
        s.opened = None;
    }
    if s.asking.as_ref().is_some_and(|a| !auth.third_is(a.who)) {
        s.asking = None; // its connection is gone
    }
    match &mut s.store {
        Store::New => {
            let (store, keeper) = begin();
            (s.store, s.keeper) = (store, keeper);
        }
        Store::Opening(o) => match work(|| o.step(LOOKS)) {
            Ok(false) => {}
            Ok(true) => {
                let Store::Opening(o) = core::mem::replace(&mut s.store, Store::New) else { return };
                s.store = match work(|| o.done()) {
                    Ok((inbox, damaged)) => {
                        let (taken, room) = inbox.taken();
                        kprint!(" [FORM] {} messages, room for {}; {} places were damaged and are wiped\n", taken, room, damaged);
                        s.lost = true; // the power may have gone in the middle of giving a pair up
                        Store::Ready(inbox)
                    }
                    Err(why) => Store::None(bad(why)),
                };
            }
            Err(why) => s.store = Store::None(bad(why)),
        },
        Store::Ready(inbox) if s.lost => {
            let pair = s.keeper.as_mut().and_then(|k| work(|| k.generation()));
            s.lost = pair.is_some_and(|pair| !work(|| inbox.give_up(pair, 4)));
        }
        Store::Ready(inbox) if now - s.tidied >= TIDY_MS => {
            s.tidied = now;
            let _ = work(|| inbox.tidy(time(now, clock)));
        }
        _ => {}
    }
}

fn begin() -> (Store, Option<Keeper<Place>>) {
    let none = |why| {
        kprint!(" [FORM] no messages on this machine: {}\n", why);
        (Store::None(why), None)
    };
    if heap::remaining() < 512 * 1024 {
        return none("no memory for their list");
    }
    let (Some((keys, messages)), Some(mut root)) = (clouddisk::messages(KEY_BLOCKS), clouddisk::root_secret()) else { return none(NOT_HERE) };
    let Some(mut keeper) = Keeper::new(keys, boot_abi::kdf::hkdf_expand32(&root, b"HEQK messages v1")) else { return none(NOT_HERE) };
    wipe(&mut root);
    let (state, whole) = work(|| (keeper.state(), keeper.mend()));
    kprint!(" [FORM] the key of the messages: {:?}{}\n", state, if whole { "" } else { ", and only one copy of it: the other one cannot be written" });
    match Opening::new(messages, APART) {
        Ok(o) => (Store::Opening(o), Some(keeper)),
        Err(why) => none(bad(why)),
    }
}

fn bad(why: BadStore) -> &'static str {
    let why = match why {
        BadStore::Small => NOT_HERE,
        BadStore::Unread => DISK,
        BadStore::Newer => "the messages were written by a newer version of HookProbe OS: nothing was changed",
    };
    kprint!(" [FORM] the messages are not read: {}\n", why);
    why
}

// ---- the owner ----

/// `POST /api/messages/open` on connection `who`, before it is answered: `owner_key=`, with `former_key=` if the messages are still closed with
/// that one, or with `anew=1` to give them all up. `false`: keep the request, a key is being stretched; ask again when `Auth::busy_for` says so.
/// `true`: answer it now ([`opened`]).
pub fn open_ready(who: usize, c: &Ctx, body: &[u8], auth: &mut Auth) -> bool {
    let s = state();
    s.answer = None;
    let Some(session) = auth.session(c.session, c.now_ms) else { return true };
    let (mut b, mut f) = ([0u8; 192], [0u8; 192]);
    let keys = (form_get(body, "owner_key", &mut b).unwrap_or("").trim(), form_get(body, "former_key", &mut f).unwrap_or("").trim());
    let went = work(|| s.go(who, c, body, session, keys, auth));
    wipe(&mut b);
    wipe(&mut f);
    // `go` has taken what belonged to this connection. What another one waits for is not touched
    let waits = went == Ok(false);
    if !waits {
        s.answer = Some(went.map(|_| ()));
    }
    !waits
}

/// The answer to it.
pub fn opened() -> Result<(), &'static str> {
    state().answer.take().unwrap_or(Err(LATE))
}

impl State {
    /// `Ok(true)`: the messages are open for this session.
    fn go(&mut self, who: usize, c: &Ctx, body: &[u8], session: [u8; 16], (key, former): (&str, &str), auth: &mut Auth) -> Result<bool, &'static str> {
        let keeper = self.keeper.as_mut().ok_or(NOT_HERE)?;
        let above = inbox(&mut self.store)?.newest_key();
        let digest = boot_abi::sha256::digest(body);
        let mine = self.asking.take_if(|a| a.who == who && a.session == session && a.body == digest);
        if matches!(mine, Some(Asking { step: Step::Make, .. })) {
            self.lost = true;
        }
        let next = match mine {
            Some(a) => {
                let mut v = auth.third_take(who).ok_or(LATE)?;
                let went = after(keeper, a, &v, above, c, auth);
                wipe(&mut v);
                went?
            }
            None => {
                change(c)?;
                // first of all, and counted: what follows costs a stretching each time
                if !auth.reauth_form(c.session, body, c.now_ms) {
                    return Err(WRONG);
                }
                if auth.third_busy() {
                    return Err(TAKEN);
                }
                let anew = form_get(body, "anew", &mut [0u8; 192]) == Some("1");
                Went::On(match keeper.state() {
                    Key::Unread => return Err(DISK),
                    Key::Damaged if !anew => return Err(DAMAGED),
                    Key::None | Key::Damaged => Step::Make,
                    Key::Ready if anew => Step::Make,
                    Key::Ready if former.is_empty() => Step::Open(0),
                    Key::Ready => Step::Former(0),
                })
            }
        };
        let step = match next {
            Went::There(opened) => {
                self.opened = Some((opened, session, c.now_ms));
                return Ok(true);
            }
            Went::On(step) => step,
        };
        let lock = match step {
            Step::Open(n) | Step::Former(n) => *keeper.locks().get(n).ok_or(DISK)?,
            Step::Make | Step::Close(_) => Lock { salt: random().ok_or(NO_RANDOM)?, rounds: ITER_NEW },
        };
        let key = if let Step::Former(_) = step { former } else { key };
        if !auth.third_begin(who, key.as_bytes(), &lock.salt, lock.rounds, c.now_ms) {
            return Err(if let Step::Former(_) = step { "this is not the former owner key" } else { TAKEN });
        }
        self.asking = Some(Asking { who, session, body: digest, lock, step });
        Ok(false)
    }
}

enum Went {
    On(Step),
    There(Opened),
}

/// The key for this step is stretched.
fn after(keeper: &mut Keeper<Place>, a: Asking, v: &[u8; 32], above: u32, c: &Ctx, auth: &mut Auth) -> Result<Went, &'static str> {
    let session = crate::mcauth::session_tag(c.session);
    let note = |what: &[u8]| { let _ = crate::ownerapi::audit_artifact("messages", 1, what, session, c.now_ms); };
    let more = |n: usize, k: &mut Keeper<Place>| n + 1 < k.locks().len();
    Ok(match a.step {
        Step::Open(n) => match keeper.open(v, a.lock) {
            Some(opened) => {
                let _ = keeper.settle(&opened); // one copy is enough to read
                Went::There(opened)
            }
            None if more(n, keeper) => Went::On(Step::Open(n + 1)),
            None => return Err(OTHER_KEY),
        },
        Step::Former(n) => match keeper.open(v, a.lock) {
            Some(opened) => Went::On(Step::Close(opened)),
            None if more(n, keeper) => Went::On(Step::Former(n + 1)),
            None => {
                auth.wrong(c.session, c.now_ms);
                return Err("this is not the former owner key");
            }
        },
        Step::Make => {
            let opened = keeper.begin(v, a.lock, random().ok_or(NO_RANDOM)?, above).ok_or(DISK)?;
            kprint!(" [FORM] the messages have a new key\n");
            note(b"a new key for the messages");
            Went::There(opened)
        }
        Step::Close(old) => {
            let new = keeper.change(&old, v, a.lock).ok_or(DISK)?;
            let _ = keeper.settle(&new); // if not, the next opening does it
            kprint!(" [FORM] the messages are closed with the new owner key from now on\n");
            note(b"the messages are closed with the new owner key");
            Went::There(new)
        }
    })
}

fn id(text: &str) -> Option<u64> {
    (text.len() == 16).then(|| u64::from_str_radix(text, 16).ok()).flatten()
}

fn inbox(s: &mut Store) -> Result<&mut Inbox<Place>, &'static str> {
    match s {
        Store::Ready(inbox) => Ok(inbox),
        Store::None(why) => Err(why),
        Store::New | Store::Opening(_) => Err("the messages are still being read: try again in a moment"),
    }
}

/// `POST /api/messages/close`: the private half goes from the memory. Any session may do that.
pub fn close(c: &Ctx) -> Result<(), &'static str> {
    own_page(c)?;
    state().opened = None;
    Ok(())
}

/// `POST /api/messages/answered` (`id=`) and `POST /api/messages/delete` (`id=`, or several with a comma between them): how many it was done for.
pub fn mark(c: &Ctx, body: &[u8], delete: bool, clock: Option<u64>) -> Result<usize, &'static str> {
    change(c)?;
    let s = state();
    let inbox = inbox(&mut s.store)?;
    let mut b = [0u8; 192];
    let ids = form_get(body, "id", &mut b).unwrap_or("");
    let most = if delete { AT_ONCE } else { 1 };
    if ids.split(',').count() > most || ids.split(',').any(|i| id(i).is_none()) {
        return Err(NO_SUCH);
    }
    let mut done = 0;
    for id in ids.split(',').filter_map(id) {
        match work(|| if delete { inbox.delete(id) } else { inbox.answered(id, time(c.now_ms as i64, clock)) }) {
            Done::Yes => done += 1,
            Done::Unknown => {}
            Done::Failed => return Err(DISK),
        }
    }
    if done == 0 { Err(NO_SUCH) } else { Ok(done) }
}

/// `GET /api/messages/one?id=`, for the session that has opened them. Nothing of it is kept.
pub fn one(c: &Ctx, query: &str, auth: &Auth, w: &mut JsonBuf) -> Result<(), &'static str> {
    let s = state();
    let (opened, _, used) = s.opened.as_mut().filter(|(_, of, _)| auth.session(c.session, c.now_ms) == Some(*of)).ok_or(NOT_OPEN)?;
    *used = c.now_ms;
    let id = given(query, "id=").ok_or(NO_SUCH)?;
    let inbox = inbox(&mut s.store)?;
    work(|| {
        let sealed = inbox.sealed(id).ok_or(NO_SUCH)?;
        let m = opened.message(id, &sealed).ok_or("this message cannot be opened: it was closed with another key, or it is damaged")?;
        w.raw("{\"ok\":true");
        for (k, v) in [("name", &m.name), ("email", &m.email), ("topic", &m.topic), ("text", &m.text)] {
            w.raw(",\"");
            w.raw(k);
            w.raw("\":");
            w.string(v);
        }
        w.raw("}");
        Ok(())
    })
}

fn given(query: &str, k: &str) -> Option<u64> {
    query.split('&').find_map(|kv| kv.strip_prefix(k)).and_then(id)
}

/// `GET /api/messages?before=`: how it stands, and the newest messages that came before that one. Times only: who wrote is closed.
pub fn render(c: &Ctx, query: &str, clock: Option<u64>, auth: &Auth, w: &mut JsonBuf) {
    use core::fmt::Write;
    let s = state();
    let key = s.keeper.as_mut().map(|k| work(|| k.state()));
    let name = match key {
        Some(Key::None) => "none",
        Some(Key::Ready) => "ready",
        Some(Key::Damaged) => "damaged",
        Some(Key::Unread) => "unread",
        None => "off",
    };
    let session = auth.session(c.session, c.now_ms);
    let open = s.opened.as_ref().is_some_and(|(_, of, _)| session == Some(*of));
    let loading = s.lost || matches!(s.store, Store::New | Store::Opening(_));
    let _ = write!(w, "{{\"key\":\"{}\",\"open\":{},\"loading\":{},\"why\":", name, open, loading);
    match &s.store {
        Store::None(why) => w.string(why),
        _ => w.raw("null"),
    }
    let Store::Ready(inbox) = &mut s.store else {
        w.raw(",\"taken\":0,\"room\":0,\"clock\":false,\"list\":[],\"more\":false}");
        return;
    };
    let (taken, room) = inbox.taken();
    let _ = write!(w, ",\"taken\":{},\"room\":{},\"clock\":{},\"list\":[", taken, room, inbox.clock_is_good(time(c.now_ms as i64, clock)));
    let mut at = given(query, "before=").unwrap_or(u64::MAX);
    for n in 0..PAGE {
        let Some(e) = inbox.before(at) else { break };
        at = e.id;
        let _ = write!(w, "{}{{\"id\":\"{:016x}\",\"came\":", if n == 0 { "" } else { "," }, e.id);
        let _ = match e.came_in {
            None => write!(w, "null"),
            Some(t) => write!(w, "{}", t),
        };
        w.raw(",\"answered\":");
        let _ = match e.answered {
            None => write!(w, "null"),
            Some(Answered::Sometime) => write!(w, "0"),
            Some(Answered::At(t)) => write!(w, "{}", t),
        };
        w.raw("}");
    }
    let _ = write!(w, "],\"more\":{}}}", inbox.before(at).is_some());
}
