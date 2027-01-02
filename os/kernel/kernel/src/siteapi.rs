// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0097 A1 (feature `visitors`): the owner brings a new website to a cloud machine.
//!
//! - `GET /api/site`: what is shown now, what is on its way, and how the last one ended.
//! - `POST /api/site/begin` (`size=<bytes>&generation=<number>&owner_key=`), then `POST /api/site/chunk?id=&off=` with at most `chunk_max`
//!   raw bytes, then `POST /api/site/finish` (`id=`). Only a signed-in owner, from Mission Control's own page.
//!
//! Pieces may come over several connections at a time, up to [`AHEAD`] of them before their turn: one after the other each costs a whole way
//! there and back (4.5 minutes for 14.5 MB at 33 ms, measured). A piece that is here already is not an error, its answer may have been lost.
//!
//! **Nothing of it is kept in memory but those few pieces:** each goes to the half of the disk that is not shown. One website at a time is on its way; a
//! new beginning gives the last one up and says so (`replaced`). While one is being checked none can begin, so there is never more than
//! one proof at a time.
//!
//! **The owner's word is not enough to show it.** Both signatures have to be right (`sitepages::Proving`), by a key that no machine has.
//! Until then, and if anything is wrong with the new one, visitors get the website that was there.
use crate::actionapi::{change, own_page, Ctx};
use crate::clouddisk::website_writing;
use crate::httpreq::form_get;
use crate::mcstate::JsonBuf;
use crate::visitors::Not;
use crate::httpreq::UPLOAD_CHUNK_MAX;
use hal::pagestore::{Check, Checked, Incoming, Refusal, MOST};
use heqk_site::{early::Early, signed};

pub const NOT_HERE: &str = "no room for a website on this machine";
pub const NO_KEY: &str = "this version of HookProbe OS knows no key for websites yet";
pub const NO_UPLOAD: &str = "no such upload: begin again";
pub const NOT_NEXT: &str = "this piece is not the next one";
pub const CHECKING: &str = "a website is being checked: wait until that is over";
pub const DISK: &str = "the disk did not answer";
/// So many pieces may be on their way at a time.
pub const AHEAD: usize = 8;
/// So long an upload waits for its next piece.
const IDLE_MS: u64 = 10 * 60 * 1000;

struct Coming {
    id: u64,
    session: [u8; 4],
    generation: u64,
    size: u64,
    got: u64,
    at_ms: u64,
    /// The longest time that the pieces of one request took to write, in ticks.
    longest: u64,
    to: Incoming,
}

enum Now {
    Nothing,
    Coming(Coming),
    Checking { check: Check, generation: u64, session: [u8; 4] },
    /// It is on the disk as it was sent; the caller of [`step`] proves it. Until [`over`] its half of the disk is not for another one.
    Proving { generation: u64 },
}

/// A name of the website, and how long it is. 0: none.
type Name = ([u8; heqk_site::NAME_MAX], usize);

struct State {
    now: Now,
    /// How many have begun: no two have the same number.
    begun: u64,
    shown: Option<(u64, [Name; heqk_site::NAMES])>,
    /// The last one that was finished, and why it is not shown.
    last: Option<(u64, Option<&'static str>)>,
}

static mut EARLY: Early<AHEAD, UPLOAD_CHUNK_MAX> = Early::new();
fn early() -> &'static mut Early<AHEAD, UPLOAD_CHUNK_MAX> {
    // SAFETY: as in `state`
    unsafe { &mut *core::ptr::addr_of_mut!(EARLY) }
}

static mut STATE: State = State { now: Now::Nothing, begun: 0, shown: None, last: None };
fn state() -> &'static mut State {
    // SAFETY: core 0 only, and no function here calls another one that takes it
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

fn refused(r: Refusal) -> &'static str {
    match r {
        Refusal::Size => "this is too large for a website, or empty",
        Refusal::Old => "its generation is older than one that was shown here: sign it again with a higher number",
        Refusal::Busy => "somebody still reads the website before this one: try again in a minute",
        Refusal::Changed => NO_UPLOAD,
        Refusal::Damaged => "the disk did not keep what was written",
        Refusal::Disk | Refusal::Nothing => DISK,
    }
}

/// Why a website is not shown, for people.
pub fn why(n: Not) -> &'static str {
    use crate::sitepages::Why;
    use signed::Bad;
    match n {
        Not::Store(r) | Not::Package(Why::Store(r)) => refused(r),
        Not::Package(Why::Room) => "its list of pages is too long for this machine",
        Not::Package(Why::Package(Bad::Signature)) => "it is not signed with the key for websites",
        Not::Package(Why::Package(Bad::Generation)) => "its generation is not the one that was announced",
        Not::Package(Why::Package(Bad::Pages)) => "a page is not the one that was signed",
        Not::Package(Why::Package(_)) => "this is not a signed website",
        Not::NoName => "it does not say for which name it is",
        Not::Program(_) => "the page server did not start",
        Not::Busy => "the website before this one has not ended yet: try again in a minute",
    }
}

/// `POST /api/site/begin`: the number that the pieces have to name, and whether another upload was given up for this one.
pub fn begin(c: &Ctx, body: &[u8], auth: &mut crate::mcauth::Auth) -> Result<(u64, bool), &'static str> {
    let session = change(c)?;
    let s = state();
    if !crate::sitepages::has_key() {
        return Err(NO_KEY);
    }
    if let Now::Checking { .. } | Now::Proving { .. } = s.now {
        return Err(CHECKING);
    }
    let mut b = [[0u8; 192]; 2];
    let [b0, b1] = &mut b;
    let size: u64 = form_get(body, "size", b0).and_then(|v| v.parse().ok()).filter(|n| (signed::FIRST as u64..=MOST).contains(n)).ok_or("this is too large for a website, or empty")?;
    let generation: u64 = form_get(body, "generation", b1).and_then(|v| v.parse().ok()).ok_or("generation=<number> required")?;
    if s.shown.is_some_and(|(g, _)| generation <= g) {
        return Err("a website with this generation or a later one is shown: sign it again with a higher number");
    }
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return Err("re-authentication failed");
    }
    let (store, mut disk) = website_writing().ok_or(NOT_HERE)?;
    let replaced = matches!(s.now, Now::Coming(_));
    s.now = Now::Nothing; // whatever happens now, the store may have forgotten it
    early().clear();
    let to = store.begin(&mut disk, generation, size).map_err(refused)?;
    s.begun += 1;
    let mut m = [0u8; 20];
    m[..4].copy_from_slice(&session);
    m[4..12].copy_from_slice(&c.now_ms.to_le_bytes());
    m[12..].copy_from_slice(&s.begun.to_le_bytes());
    let id = u64::from_le_bytes(*boot_abi::sha256::digest(&m).first_chunk().unwrap_or(&[0; 8]));
    s.now = Now::Coming(Coming { id, session, generation, size, got: 0, at_ms: c.now_ms, longest: 0, to });
    Ok((id, replaced))
}

/// The upload with this number, if this session began it and it is not forgotten.
fn mine<'a>(now: &'a mut Now, id: &str, c: &Ctx, session: [u8; 4]) -> Result<&'a mut Coming, &'static str> {
    let id = if id.len() == 16 { u64::from_str_radix(id, 16).ok() } else { None };
    match now {
        Now::Coming(u) if Some(u.id) == id && u.session == session && c.now_ms.saturating_sub(u.at_ms) <= IDLE_MS => Ok(u),
        _ => Err(NO_UPLOAD),
    }
}

/// `POST /api/site/chunk`: how much is on the disk now, without what waits for its turn.
pub fn chunk(c: &Ctx, query: &str, body: &[u8]) -> Result<u64, &'static str> {
    let session = own_page(c)?;
    let given = |k: &str| query.split('&').find_map(|kv| kv.strip_prefix(k)).unwrap_or("");
    let s = state();
    let u = mine(&mut s.now, given("id="), c, session)?;
    let off = given("off=").parse::<u64>().ok().filter(|off| !body.is_empty() && off.checked_add(body.len() as u64).is_some_and(|end| end <= u.size)).ok_or(NOT_NEXT)?;
    if off + body.len() as u64 <= u.got {
        return Ok(u.got); // sent again; what is on the disk is proven at the end
    }
    if off != u.got {
        if !early().keep(u.got, off, body) {
            return Err(NOT_NEXT);
        }
        u.at_ms = c.now_ms;
        return Ok(u.got);
    }
    let (_, mut disk) = website_writing().ok_or(NOT_HERE)?;
    let (mut next, began) = (Some(body), crate::clock::ticks());
    while let Some(piece) = next {
        if let Err(r) = u.to.write(&mut disk, piece) {
            s.now = Now::Nothing;
            return Err(refused(r));
        }
        (u.got, u.at_ms) = (u.got + piece.len() as u64, c.now_ms);
        next = early().take(u.got);
    }
    u.longest = u.longest.max(crate::clock::ticks().wrapping_sub(began));
    Ok(u.got)
}

/// `POST /api/site/finish`: all of it is here. It is checked from now on, and `GET /api/site` says how that ended.
pub fn finish(c: &Ctx, body: &[u8]) -> Result<(), &'static str> {
    let session = change(c)?;
    let s = state();
    let u = mine(&mut s.now, form_get(body, "id", &mut [0u8; 192]).unwrap_or(""), c, session)?;
    if u.got != u.size {
        return Err("the website is not complete");
    }
    kprint!(" [SITE] generation {}: {} bytes came, at most {} us at a time\n", u.generation, u.size, u.longest.saturating_mul(1_000_000) / crate::clock::freq().max(1));
    let (_, mut disk) = website_writing().ok_or(NOT_HERE)?;
    let Now::Coming(u) = core::mem::replace(&mut s.now, Now::Nothing) else { return Err(NO_UPLOAD) };
    s.now = Now::Checking { check: u.to.finish(&mut disk).map_err(refused)?, generation: u.generation, session };
    Ok(())
}

/// One step of the check, from the serve loop. What comes back is on the disk as it was sent; the caller proves and shows it, and says
/// with [`over`] how that ended.
pub fn step(room: &mut [u8], now_ms: u64) -> Option<(Checked, [u8; 4])> {
    let s = state();
    let Now::Checking { check, generation, session } = &mut s.now else { return None };
    let (generation, session) = (*generation, *session);
    let went = crate::clouddisk::website().map_or(Err(Refusal::Disk), |(_, disk)| check.step(&disk, room));
    match went {
        Ok(None) => None,
        Ok(Some(c)) => {
            s.now = Now::Proving { generation };
            Some((c, session))
        }
        Err(r) => {
            over(generation, Err(Not::Store(r)), session, now_ms);
            None
        }
    }
}

pub fn over(generation: u64, r: Result<(), Not>, session: [u8; 4], now_ms: u64) {
    let said = r.err().map(why);
    // SAFETY: as in `state`; `step` uses nothing of it after this
    let s = unsafe { &mut *core::ptr::addr_of_mut!(STATE) };
    (s.now, s.last) = (Now::Nothing, Some((generation, said)));
    kprint!(" [SITE] owner: generation {}: {}\n", generation, said.unwrap_or("it is shown now"));
    if said.is_none() {
        let _ = crate::ownerapi::audit_artifact("site", 1, b"a new website is shown", session, now_ms);
    }
}

/// From now on visitors get this one.
pub fn shows<'a>(generation: u64, names: impl Iterator<Item = &'a str>) {
    let mut all: [Name; heqk_site::NAMES] = [([0; heqk_site::NAME_MAX], 0); heqk_site::NAMES];
    for ((to, n), name) in all.iter_mut().zip(names) {
        *n = name.len().min(to.len());
        to[..*n].copy_from_slice(&name.as_bytes()[..*n]);
    }
    state().shown = Some((generation, all));
}

/// `GET /api/site`.
pub fn render(w: &mut JsonBuf) {
    use core::fmt::Write;
    let s = state();
    let _ = write!(w, "{{\"available\":{},\"most\":{},\"shown\":", crate::sitepages::has_key() && crate::clouddisk::website().is_some(), MOST);
    match &s.shown {
        None => w.raw("null"),
        Some((generation, names)) => {
            let _ = write!(w, "{{\"generation\":{},\"names\":[", generation);
            for (i, (name, n)) in names.iter().filter(|(_, n)| *n > 0).enumerate() {
                w.raw(if i == 0 { "" } else { "," });
                w.string(core::str::from_utf8(&name[..*n]).unwrap_or(""));
            }
            w.raw("]}");
        }
    }
    w.raw(",\"coming\":");
    let _ = match &s.now {
        Now::Nothing => write!(w, "null"),
        Now::Coming(u) => write!(w, "{{\"generation\":{},\"size\":{},\"received\":{},\"checking\":false}}", u.generation, u.size, u.got),
        Now::Checking { generation, .. } | Now::Proving { generation } => write!(w, "{{\"generation\":{},\"checking\":true}}", generation),
    };
    w.raw(",\"last\":");
    match s.last {
        None => w.raw("null"),
        Some((generation, why)) => {
            let _ = write!(w, "{{\"generation\":{},\"shown\":{},\"why\":", generation, why.is_none());
            match why {
                None => w.raw("null"),
                Some(t) => w.string(t),
            }
            w.raw("}");
        }
    }
    let _ = write!(w, ",\"servers\":{{\"running\":{},\"places\":{}}}}}", crate::tlshost::running(), crate::tlshost::HOUSES * hal::tlsabi::SLOTS);
}
