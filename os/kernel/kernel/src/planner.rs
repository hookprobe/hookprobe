// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Bench `planner` (CM5, never shipped, with `apmodel`): the incident view's "Explained on this device" card
//! (the Conductor's note of 2026-12-08 05:17Z). The HTTP side asks for an incident's explanation; the access point
//! loop (`apjoin`) runs it as one Conductor job on the device's own model, job after job in the heap's job arena,
//! and keeps the owner object (`view::render`) here for the page to fetch.
//!
//! What a press starts (the Conductor's point 4 leaves it to the kernel and the operator; this is the bench's
//! choice, said plainly): the explainer job the issuer builds for the incident's NEWEST detection with the device's
//! live flows, the same job an alert gets. One job at a time; a press on another incident meanwhile is refused with
//! a message, not queued behind it.
//!
//! Fixed memory only: `SLOTS` incidents' objects, the oldest replaced. Core 0 only (the HTTP server and the access
//! point loop both run there).

use crate::jobissue::DetIn;

/// Incidents whose last object is kept.
const SLOTS: usize = 4;
/// An object older than this is not given again: a press runs a new job (operator 2026-12-03: 15 min compute/TTL).
pub const TTL_S: u64 = 15 * 60;
/// The largest owner object kept (an explainer's is about 1 KiB; `view::RENDER_MAX` bounds what the harness writes).
pub const VIEW_MAX: usize = conductor_core::view::RENDER_MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum St {
    Empty,
    Queued,
    Running,
    Done,
}

struct Slot {
    src: u32,
    st: St,
    len: usize,
    /// When the job was asked for (ms of the loop's clock), to pick the slot to replace.
    at_ms: u64,
    det: DetIn,
    /// `clock::ticks()` when the job ended (the card's `computed_at`, and the TTL).
    done_ticks: u64,
    view: [u8; VIEW_MAX],
    /// The job ended with no object (the issuer refused it, or the job was lost): why.
    why: &'static str,
}

const EMPTY: Slot = Slot { src: 0, st: St::Empty, len: 0, at_ms: 0, det: DetIn { rule_id: 0, src: 0, dst: 0, dport: 0, ts_ms: 0 }, done_ticks: 0, view: [0; VIEW_MAX], why: "" };
// SAFETY (both): core 0 only, see the module comment.
static mut TABLE: [Slot; SLOTS] = [EMPTY; SLOTS];
/// None = the device's model can explain now; Some(why) = it cannot (no model in this boot, still loading, ...).
static mut NOT_READY: Option<&'static str> = Some("The device's model is still loading; try again in a minute.");
/// `error` of a 503: the page takes the button away only for `not_configured` (UI #2170).
static mut NOT_READY_CODE: &str = "loading";

fn table() -> &'static mut [Slot; SLOTS] {
    unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }
}

/// What the page is answered.
pub enum Answer {
    /// The owner object, as the harness wrote it, with when the job ended (`clock::ticks()`) and the detection it
    /// answered for (as picked when the POST arrived): the card's `computed_at` and `explains` (Conductor 2026-12-09).
    Done(&'static [u8], u64, DetIn),
    Pending,
    /// No job (503 with this `error` code and message): `busy` (another incident is being explained), `loading`
    /// (the model is not in place yet), `not_configured` (no model in this boot), `failed` (this incident's job ended
    /// without an answer).
    Refused(&'static str, &'static str),
    /// GET for an incident nobody asked about (404).
    Unknown,
}

/// The access point loop says whether a job can start now.
/// An `Err` means no model in this boot (`not_configured`); before the first call the model is `loading`.
pub fn set_ready(r: Result<(), &'static str>) {
    unsafe {
        NOT_READY = r.err();
        NOT_READY_CODE = "not_configured";
    }
}

/// `GET /api/planner/status`: Ok = configured (a job can run now), Err = the message the page shows.
pub fn status() -> Result<(), &'static str> {
    match unsafe { NOT_READY } {
        Some(why) => Err(why),
        None => Ok(()),
    }
}

fn answer_of(s: &'static Slot) -> Answer {
    match s.st {
        St::Queued | St::Running => Answer::Pending,
        St::Done if s.len > 0 => Answer::Done(&s.view[..s.len], s.done_ticks, s.det),
        St::Done => Answer::Refused("failed", s.why),
        St::Empty => Answer::Unknown,
    }
}

fn stale(s: &Slot) -> bool {
    s.st == St::Done && (s.len == 0 || crate::clock::ticks().saturating_sub(s.done_ticks) / crate::clock::freq().max(1) >= TTL_S)
}

/// `POST /api/planner/incidents/:id/explain` with the incident's newest detection. An incident explained less than
/// `TTL_S` ago gets its object again (no second job); one being explained gets `Pending`; a new one, an older object
/// or a failed job starts a job if the model is free, else it is refused (an older object is still given then).
pub fn ask(det: DetIn, now_ms: u64) -> Answer {
    if let Err(why) = status() {
        return Answer::Refused(unsafe { NOT_READY_CODE }, why);
    }
    let t = table();
    let mine = t.iter().position(|s| s.st != St::Empty && s.src == det.src);
    if let Some(i) = mine {
        if !stale(&t[i]) {
            let s: &'static Slot = &t[i];
            return answer_of(s);
        }
    }
    if t.iter().any(|s| matches!(s.st, St::Queued | St::Running)) {
        if let Some(i) = mine.filter(|&i| t[i].len > 0) {
            let s: &'static Slot = &t[i];
            return answer_of(s);
        }
        return Answer::Refused("busy", "The device's model is explaining another incident; try again when it has finished (about three minutes).");
    }
    // this incident's own slot, else the oldest finished slot (or an empty one), takes the job
    let i = mine.unwrap_or_else(|| (0..SLOTS).min_by_key(|&i| if t[i].st == St::Empty { 0 } else { t[i].at_ms.saturating_add(1) }).unwrap_or(0));
    t[i].src = det.src;
    t[i].st = St::Queued;
    t[i].len = 0;
    t[i].at_ms = now_ms;
    t[i].det = det;
    t[i].why = "";
    kprint_ask(det.src);
    Answer::Pending
}

fn kprint_ask(src: u32) {
    arch_aarch64::_print(format_args!(" [PLANNER] the owner asked for an explanation of inc:heqk:{}.{}.{}.{}: queued for the device's model\n", src >> 24, (src >> 16) & 0xff, (src >> 8) & 0xff, src & 0xff));
}

/// `GET /api/planner/incidents/:id/explain`.
pub fn get(src: u32) -> Answer {
    let t = table();
    match t.iter().position(|s| s.st != St::Empty && s.src == src) {
        Some(i) => {
            let s: &'static Slot = &t[i];
            answer_of(s)
        }
        None => Answer::Unknown,
    }
}

/// The access point loop takes the queued job (marking it running).
pub fn take() -> Option<DetIn> {
    let s = table().iter_mut().find(|s| s.st == St::Queued)?;
    s.st = St::Running;
    Some(s.det)
}

/// The job for `src` ended: its owner object (empty = none, with `why`).
pub fn done(src: u32, view: &[u8], why: &'static str) {
    let Some(s) = table().iter_mut().find(|s| s.st == St::Running && s.src == src) else { return };
    let n = if view.len() <= VIEW_MAX { view.len() } else { 0 };
    s.view[..n].copy_from_slice(&view[..n]);
    s.len = n;
    s.why = if n == 0 && why.is_empty() { "The job ended without an answer the device could show." } else { why };
    s.done_ticks = crate::clock::ticks();
    s.st = St::Done;
}
