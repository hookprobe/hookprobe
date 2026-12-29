// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HSP inside the device's HTP v2 session (spec section 11; storage requirements K7 after ADR 0078 amendment 1).
//! The kernel's channel opens and seals the records and hands over the storage frames with the session and the
//! device the handshake proved (`Dgram::session`). Here `hsp_link::desk::Desk` keeps one `hsp_link::Server` for
//! each session (the parts, acknowledgements and resends of HSP specification section 3a), and a whole request
//! runs on the command core with that device as its `Authority`.
//!
//! **One request at a time, across all sessions (bench).** A request is put together in one buffer of
//! `STREAM_MAX` bytes, which then holds the answer while it is sent. The desk says whose turn it is: a session
//! that waits is noted and called, and one that stands still or had its time gives way to it (Conductor, #1815
//! 2026-12-28 17:01Z). How much memory storage may take beside the models is K11's to decide.
//!
//! **Every request the desk hands out is given back**, answered or not ([`give_back`]): one that the engine can
//! never take, one whose store closed, one whose commit the volume did not confirm, and one whose session ended.
//! Otherwise its buffer would stay taken, and no device could store anything until the service restarts.
use crate::engine::Start;
use crate::Out;
use hal::storabi::Dgram;
use hsp_link::desk::Desk;
use hsp_link::{Error, ACK, FRAME_MAX, STREAM_MAX};

/// Sessions followed at once: the kernel's table (`htpnode::SLOTS`).
const LINKS: usize = 8;

/// Where the request is that the desk handed out: its slot, and what of the buffer is its message and its whole.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Request {
    None,
    /// Whole in the buffer; the engine has not taken it yet.
    Waiting(usize, usize, usize),
    /// On the engine.
    Running(usize),
}

struct Links {
    desk: Desk<LINKS>,
    /// The session of each slot as the kernel names it; a new generation in the same slot is a new session.
    who: [Option<Dgram>; LINKS],
    request: Request,
    /// Frames dropped because the buffer was another session's, or this one's own request still ran.
    waited: u32,
}

static mut L: Links = Links { desk: Desk::new(), who: [const { None }; LINKS], request: Request::None, waited: 0 };
/// The request being put together or run, then the answer being sent.
static mut BUF: [u8; STREAM_MAX] = [0; STREAM_MAX];

fn links() -> &'static mut Links {
    // SAFETY: one thread, one call at a time.
    unsafe { &mut *core::ptr::addr_of_mut!(L) }
}
fn buf() -> &'static mut [u8; STREAM_MAX] {
    // SAFETY: as for `links`.
    unsafe { &mut *core::ptr::addr_of_mut!(BUF) }
}

/// The device of a session descriptor, if it is one.
pub fn device(who: &Dgram) -> Option<u64> {
    who.as_session().map(|(d, _, _)| d)
}

/// The slot of this session. If the slot held an older session, that one is over.
fn slot(l: &mut Links, who: &Dgram, now: i64) -> Option<usize> {
    let (_, slot, gen) = who.as_session()?;
    let i = slot as usize;
    let held = l.who.get_mut(i)?;
    if held.as_ref().and_then(|w| w.as_session()).map(|s| s.2) != Some(gen) {
        *held = Some(Dgram { len: 0, ..*who });
        l.desk.ended(i);
        if matches!(l.request, Request::Waiting(w, _, _) if w == i) {
            // the engine never saw it, and nobody waits for its answer
            give_back(l, i, now, None);
        }
    }
    Some(i)
}

/// The request of slot `i` is done: with its answer in the buffer (`(message, total)`), or without one. Without
/// one its device hears nothing more about it and gives up on its own; the buffer is free either way.
fn give_back(l: &mut Links, i: usize, now: i64, answer: Option<(usize, usize)>) {
    l.request = Request::None;
    // more than the buffer holds is what the desk refuses: the turn is over, and the same request does not run again
    let (message, total) = answer.unwrap_or((0, STREAM_MAX + 1));
    let _ = l.desk.answer(i, now, message, total);
}

/// A storage frame arrived in a session.
pub fn receive(who: &Dgram, frame: &[u8], now_ms: u64, out: &mut Out) {
    let (l, now) = (links(), now_ms as i64);
    let Some(i) = slot(l, who, now) else { return };
    let mut reply = [0u8; ACK];
    match l.desk.receive(i, now, frame, buf(), &mut reply) {
        Ok(t) => {
            if t.reply_len > 0 {
                out.send(who, &reply[..t.reply_len]);
            }
            if let Some((message, total)) = t.whole {
                l.request = Request::Waiting(i, message, total);
            }
        }
        Err(Error::Busy) => l.waited = l.waited.wrapping_add(1),
        Err(_) => {}
    }
    pump(now_ms, out);
}

/// The engine is done with the request of session `who`. `answer`: `len` bytes of message and `data` bytes of bulk,
/// in the command core's buffers, moved into this module's buffer, which the link sends from. `None`: there is no
/// answer (the store closed under it, or the volume did not confirm its commit).
pub fn answered(who: &Dgram, answer: Option<(usize, usize)>, now_ms: u64, out: &mut Out) {
    let l = links();
    let Request::Running(i) = l.request else { return };
    if who.as_session().map(|(_, s, _)| s as usize) != Some(i) {
        return;
    }
    let answer = answer.and_then(|(len, data)| {
        let msg = crate::hsp::answer(len);
        let total = msg.len() + data;
        let b = buf().get_mut(..total)?;
        b[..msg.len()].copy_from_slice(msg);
        if data != 0 {
            b[msg.len()..].copy_from_slice(crate::hsp::data(0, data)?);
        }
        Some((msg.len(), total))
    });
    give_back(l, i, now_ms as i64, answer);
    pump(now_ms, out);
}

/// Start a waiting request on the engine and send what the links have to send. Called on every call of the service.
pub fn pump(now_ms: u64, out: &mut Out) {
    let (l, now) = (links(), now_ms as i64);
    if let Request::Waiting(i, message, total) = l.request {
        let start = match &l.who[i] {
            Some(who) => crate::engine::start_session(who, &buf()[..message], &buf()[message..total]),
            None => Start::Never,
        };
        match start {
            Start::Taken => l.request = Request::Running(i),
            Start::Later => {}
            Start::Never => give_back(l, i, now, None),
        }
    }
    let mut f = [0u8; FRAME_MAX];
    while out.room() {
        let Some((i, n)) = l.desk.poll(now, &buf()[..], &mut f) else { break };
        if let Some(who) = &l.who[i] {
            out.send(who, &f[..n]);
        }
    }
}

/// When the links want to be called with no event (milliseconds of the kernel's clock); `u64::MAX`: never.
pub fn deadline() -> u64 {
    links().desk.deadline().map_or(u64::MAX, |d| d.max(0) as u64)
}

/// Frames that waited (another session held the buffer, or the session's own request still ran).
pub fn waited() -> u32 {
    links().waited
}
