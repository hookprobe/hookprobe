// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! HSP inside the device's HTP v2 session (spec section 11; storage requirements K7 after ADR 0078 amendment 1).
//! The kernel's channel opens and seals the records and hands over the storage frames with the session and the
//! device the handshake proved (`Dgram::session`). Here each session has one `hsp_link::Server` (the parts,
//! acknowledgements and resends of HSP specification section 3a), and a whole request runs on the command core
//! with that device as its `Authority`.
//!
//! **One request at a time, across all sessions (bench).** A request is put together in one buffer of
//! `STREAM_MAX` bytes, which then holds the answer while it is sent. A second session's request waits: its parts
//! are not acknowledged, so its device sends them again. How much memory storage may take beside the models is
//! K11's to decide.
use crate::Out;
use hal::storabi::Dgram;
use hsp_link::{Server, ACK, FRAME_MAX, STREAM_MAX};

/// Sessions followed at once: the kernel's table (`htpnode::SLOTS`).
const LINKS: usize = 8;
/// An exchange holds the buffer at most this long after its device's last frame (or, for an answer, after the
/// answer was ready): a request half received, or an answer nobody acknowledges. Then the exchange is dropped
/// and the buffer is free for another session (the device gone, or its session ended). A waiting device's `Call`
/// resends for about 20 s, and so would `Server`: under 10 s, a second device that began meanwhile is not timed
/// out (Conductor, #1815 2026-12-20 13:17Z).
const HOLD_MS: u64 = 5_000;

struct Link {
    /// The session as the kernel names it; a new generation in the same slot is a new session.
    who: Dgram,
    server: Server,
    /// The request is whole and waits for the engine (`(message, total)`).
    waiting: Option<(usize, usize)>,
    /// The command ran and its answer is in the buffer.
    answered: bool,
    /// The request is on the engine.
    running: bool,
    /// When the device's last frame came.
    last_ms: u64,
}

static mut L: [Option<Link>; LINKS] = [const { None }; LINKS];
/// The request being put together or run, then the answer being sent.
static mut BUF: [u8; STREAM_MAX] = [0; STREAM_MAX];
/// The link whose exchange holds `BUF`.
static mut OWNER: Option<usize> = None;
/// Frames dropped because another session's request held the buffer, or the link was unknown.
static mut WAITED: u32 = 0;

fn links() -> &'static mut [Option<Link>; LINKS] {
    // SAFETY: one thread, one call at a time.
    unsafe { &mut *core::ptr::addr_of_mut!(L) }
}
fn buf() -> &'static mut [u8; STREAM_MAX] {
    // SAFETY: as for `links`.
    unsafe { &mut *core::ptr::addr_of_mut!(BUF) }
}
fn owner() -> &'static mut Option<usize> {
    // SAFETY: as for `links`.
    unsafe { &mut *core::ptr::addr_of_mut!(OWNER) }
}

/// The device of a session descriptor, if it is one.
pub fn device(who: &Dgram) -> Option<u64> {
    who.as_session().map(|(d, _, _)| d)
}

/// The link for this session: the slot's, or a fresh one if the slot now holds a newer session.
fn link(who: &Dgram) -> Option<usize> {
    let (_, slot, gen) = who.as_session()?;
    let i = slot as usize;
    let l = links().get_mut(i)?;
    if !l.as_ref().is_some_and(|l| l.who.as_session().map(|s| s.2) == Some(gen)) {
        if *owner() == Some(i) {
            *owner() = None;
        }
        *l = Some(Link { who: Dgram { len: 0, ..*who }, server: Server::new(), waiting: None, answered: false, running: false, last_ms: 0 });
    }
    Some(i)
}

/// A storage frame arrived in a session.
pub fn receive(who: &Dgram, frame: &[u8], now_ms: u64, out: &mut Out) {
    let Some(i) = link(who) else { return };
    if owner().is_some_and(|o| o != i) {
        // another session's request holds the buffer: this one's device sends its parts again
        // SAFETY: as for `links`.
        unsafe { *core::ptr::addr_of_mut!(WAITED) += 1 };
        return;
    }
    let l = links()[i].as_mut().unwrap();
    l.last_ms = now_ms;
    let mut reply = [0u8; ACK];
    let Ok(t) = l.server.receive(now_ms as i64, frame, buf(), &mut reply) else { return };
    if t.reply_len > 0 {
        out.send(&l.who, &reply[..t.reply_len]);
    }
    if t.reply_len > 0 || t.whole.is_some() {
        *owner() = Some(i);
    }
    if let Some(whole) = t.whole {
        // a newer exchange ended the one before: its answer, if any, has nowhere to go
        l.answered = false;
        l.waiting = Some(whole);
    }
    pump(now_ms, out);
}

/// The engine's answer to the request of session `who`: `len` bytes of message and `data` bytes of bulk, in the
/// command core's buffers. Moved into this module's buffer, which the link sends from.
pub fn answered(who: &Dgram, len: usize, data: usize, now_ms: u64, out: &mut Out) {
    let Some(i) = link(who) else { return };
    if *owner() != Some(i) {
        return;
    }
    let msg = crate::hsp::answer(len);
    let b = buf();
    let total = msg.len() + data;
    if total > b.len() {
        return;
    }
    b[..msg.len()].copy_from_slice(msg);
    match crate::hsp::data(0, data) {
        Some(d) => b[msg.len()..total].copy_from_slice(d),
        None if data == 0 => {}
        None => return,
    }
    let l = links()[i].as_mut().unwrap();
    l.running = false;
    // the device's silence counts from here: the command's own run time is not its silence
    l.last_ms = now_ms;
    if l.server.answer(msg.len(), total).is_ok() {
        l.answered = true;
    }
    pump(now_ms, out);
}

/// Start a waiting request on the engine, send what the links have to send, and free the buffer once the
/// exchange holding it is over. Called on every call of the service.
pub fn pump(now_ms: u64, out: &mut Out) {
    let now = now_ms as i64;
    for i in 0..LINKS {
        let Some(l) = links()[i].as_mut() else { continue };
        if let Some((message, total)) = l.waiting {
            let b = buf();
            if crate::engine::start_session(&l.who, &b[..message], &b[message..total]) {
                (l.waiting, l.running) = (None, true);
            }
        }
        if *owner() == Some(i) && !l.running && l.waiting.is_none() && now_ms >= l.last_ms.saturating_add(HOLD_MS) {
            // a request half received or an answer unacknowledged, its device silent: drop the exchange, free the buffer
            l.server = Server::new();
            l.answered = false;
            *owner() = None;
        }
        let mut f = [0u8; FRAME_MAX];
        while out.room() {
            match l.server.poll(now, &buf()[..], &mut f) {
                Ok(Some(n)) => out.send(&l.who, &f[..n]),
                Ok(None) => break,
                Err(_) => {
                    // the device stopped acknowledging: the exchange is over
                    l.answered = false;
                    if *owner() == Some(i) {
                        *owner() = None;
                    }
                    break;
                }
            }
        }
        if *owner() == Some(i) && l.answered && l.server.deadline().is_none() {
            // the answer is all acknowledged: the buffer is free
            l.answered = false;
            *owner() = None;
        }
    }
}

/// When the links want to be called with no event (milliseconds of the kernel's clock); `u64::MAX`: never.
pub fn deadline() -> u64 {
    let hold = owner().and_then(|o| links()[o].as_ref()).filter(|l| !l.running && l.waiting.is_none()).map_or(u64::MAX, |l| l.last_ms.saturating_add(HOLD_MS));
    links().iter().flatten().filter_map(|l| l.server.deadline()).map(|d| d.max(0) as u64).min().unwrap_or(u64::MAX).min(hold)
}

/// Frames that waited (another session held the buffer).
pub fn waited() -> u32 {
    // SAFETY: as for `links`.
    unsafe { *core::ptr::addr_of!(WAITED) }
}
