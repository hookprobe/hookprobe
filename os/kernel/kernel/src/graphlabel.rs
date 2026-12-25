// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `POST /api/graph/label` (bench `graphsrv`; ADR 0089 D6): the owner's judgement on a detection or an incident,
//! sent to the graph server as `CMD_LABEL`. **This route is the only sender of that command**: it runs only for an
//! owner session, with the same guards as every owner write (origin, CSRF token, the per-session write budget).
//!
//! Form body: `target=det:heqk:<n>` or `target=inc:heqk:<a.b.c.d>`, `verdict=right|wrong|unsure`,
//! `reason=own_device|expected_service|test_traffic|real_attack|other`. No free text (the closed lists of
//! `neuro_core::labeltab`).
//!
//! The graph's target id for both kinds is `epoch << 48 | sequence`: `sequence` is the detection's number in this
//! boot (`det:heqk:<n>`), and an incident is named by the FIRST detection of its source since that source last
//! had no detection in the ring (`McState::label_first_for`: the number stays when the ring overwrites that
//! detection), sent with kind incident. `epoch` tells boots apart (see `set_boots`). The label table lives in
//! the server's memory: a label is kept until restart, and the answer says so.
//!
//! The label's time is wall-clock seconds when the device has a clock, else seconds since start; the answer's
//! `clock` says which (`label_time`).
//!
//! A stored label is shown as `"label":{"verdict","reason","at","clock"}` in the rows of `GET /api/detections`
//! and `GET /api/incidents` and in `GET /api/incidents/<id>`. Each of those requests reads the server's table
//! once (`show_begin`), and the rows look their id up in that copy (`shown`). `GET /api/capabilities` carries
//! `"graph_labels":true` in a build with this route and no such key in any other.

use neuro_core::labeltab as lt;

/// Epoch of a unit with no boot counter kept across restarts (QEMU, no sealed snapshot): ids repeat after a restart.
pub const EPOCH_NOT_KEPT: u16 = 0xffff;
static mut EPOCH: u16 = EPOCH_NOT_KEPT;

/// The sealed snapshot's boot counter (1 on the first boot) becomes the epoch, 1..=65534 (it wraps past that).
pub fn set_boots(boots: u64) {
    if boots > 0 {
        // SAFETY: written once at start, on the AP loop's core, before Mission Control serves.
        unsafe { EPOCH = ((boots - 1) % 65_534) as u16 + 1 };
    }
}

pub fn epoch() -> u16 {
    unsafe { EPOCH }
}

/// A target id: `epoch << 48 | sequence`. None for a sequence that does not fit 48 bits.
pub fn target_id(epoch: u16, seq: u64) -> Option<u64> {
    (seq < 1 << 48).then_some((epoch as u64) << 48 | seq)
}

/// What a request asks, before any lookup.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    Detection(u64),
    Incident(u32),
}

fn parse_target(s: &str) -> Option<Target> {
    if let Some(n) = s.strip_prefix("det:heqk:") {
        return (!n.is_empty() && n.len() <= 15 && n.bytes().all(|c| c.is_ascii_digit())).then(|| n.parse().ok()).flatten().map(Target::Detection);
    }
    let ip = s.strip_prefix("inc:heqk:")?;
    let (mut v, mut parts) = (0u32, 0);
    for t in ip.split('.') {
        let o: u32 = t.parse().ok().filter(|&o| o <= 255 && !t.is_empty() && t.len() <= 3 && t.bytes().all(|c| c.is_ascii_digit()))?;
        v = v << 8 | o;
        parts += 1;
    }
    (parts == 4 && v != 0).then_some(Target::Incident(v))
}

/// The form's three fields as (target, verdict, reason), or why not.
pub fn parse(target: &str, verdict: &str, reason: &str) -> Result<(Target, u8, u8), &'static str> {
    let t = parse_target(target).ok_or("target: det:heqk:<n> or inc:heqk:<address>")?;
    let v = match verdict {
        "right" => lt::V_RIGHT,
        "wrong" => lt::V_WRONG,
        "unsure" => lt::V_UNSURE,
        _ => return Err("verdict: right, wrong or unsure"),
    };
    let r = match reason {
        "own_device" => lt::R_OWN_DEVICE,
        "expected_service" => lt::R_EXPECTED_SERVICE,
        "test_traffic" => lt::R_TEST_TRAFFIC,
        "real_attack" => lt::R_REAL_ATTACK,
        "other" => lt::R_OTHER,
        _ => return Err("reason: own_device, expected_service, test_traffic, real_attack or other"),
    };
    Ok((t, v, r))
}

/// A stored label, for the answer.
pub struct Stored {
    pub kind: &'static str,
    pub id: u64,
    pub seq: u64,
    /// The label's time is wall-clock seconds (false: seconds since start).
    pub clock: bool,
}

/// A label's time and whether it is wall-clock time. `epoch_ms` is the kernel's wall clock (`McState::epoch_at_ms`),
/// which counts from 0 at start until an NTP answer or the board's clock sets it. It is taken as a clock when it is
/// not before `NTP_FLOOR_UNIX` (2026-01-01, the floor the NTP client itself applies) and its seconds fit 32 bits:
/// then the time is `epoch_ms / 1000`. Otherwise the time is `uptime_s`, seconds since start, as before.
pub fn label_time(epoch_ms: u64, uptime_s: u64) -> (u32, bool) {
    let s = epoch_ms / 1000;
    if s >= crate::mcstate::NTP_FLOOR_UNIX && s <= u32::MAX as u64 {
        (s as u32, true)
    } else {
        (uptime_s as u32, false)
    }
}

/// Is a stored label's time wall-clock time? Seconds since start reach `NTP_FLOOR_UNIX` only after 56 years.
pub fn time_is_clock(ts: u32) -> bool {
    ts as u64 >= crate::mcstate::NTP_FLOOR_UNIX
}

fn verdict_name(v: u8) -> Option<&'static str> {
    Some(match v {
        lt::V_RIGHT => "right",
        lt::V_WRONG => "wrong",
        lt::V_UNSURE => "unsure",
        _ => return None,
    })
}

fn reason_name(r: u8) -> Option<&'static str> {
    Some(match r {
        lt::R_OWN_DEVICE => "own_device",
        lt::R_EXPECTED_SERVICE => "expected_service",
        lt::R_TEST_TRAFFIC => "test_traffic",
        lt::R_REAL_ATTACK => "real_attack",
        lt::R_OTHER => "other",
        _ => return None,
    })
}

/// The labels the graph server held when the request now being answered began. Filled by `show_begin`, emptied
/// by `show_end`; outside those two nothing is shown (the SSE update and the self-tests render the same rows).
struct Shown {
    on: bool,
    n: usize,
    recs: [lt::Rec; lt::LABELS],
}
static mut SHOWN: Shown = Shown { on: false, n: 0, recs: [lt::Rec { target: 0, ts: 0, tkind: 0, what: 0, verdict: 0, reason: 0 }; lt::LABELS] };

fn shown_tab() -> &'static mut Shown {
    // SAFETY: Mission Control answers one request at a time, on one core; no reference is kept across a call.
    unsafe { &mut *core::ptr::addr_of_mut!(SHOWN) }
}

/// Read the server's labels once (one `CMD_LABELS`), for the rows of this request. With no server loaded (then
/// no label was stored either), or an answer that is not the whole table, nothing is shown.
pub fn show_begin() {
    let sh = shown_tab();
    (sh.on, sh.n) = (false, 0);
    let whole = crate::graphhost::labels_each(|r| {
        if r.what == lt::W_LABEL && sh.n < lt::LABELS {
            sh.recs[sh.n] = r;
            sh.n += 1;
        }
    });
    if whole == Some(true) {
        sh.on = true;
    } else {
        sh.n = 0;
    }
}

pub fn show_end() {
    let sh = shown_tab();
    (sh.on, sh.n) = (false, 0);
}

/// The label of target `seq` of this boot among those `show_begin` read: (verdict, reason, time, the time is
/// wall-clock). None outside a request that shows labels, for a target with no label, or for a value off the lists.
pub fn shown(tkind: u8, seq: u64) -> Option<(&'static str, &'static str, u32, bool)> {
    let sh = shown_tab();
    if !sh.on {
        return None;
    }
    let id = target_id(epoch(), seq).filter(|&i| i != 0)?;
    let r = sh.recs[..sh.n.min(lt::LABELS)].iter().find(|r| r.tkind == tkind && r.target == id)?;
    Some((verdict_name(r.verdict)?, reason_name(r.reason)?, r.ts, time_is_clock(r.ts)))
}

/// Every guard, the lookup and the send. Ok or why refused.
pub fn submit(c: &crate::actionapi::Ctx, body: &[u8], st: &crate::mcstate::McState) -> Result<Stored, &'static str> {
    if c.session.is_none() {
        return Err("no owner session");
    }
    if !crate::actionapi::origin_ok(c.origin, c.host) {
        return Err("origin");
    }
    if !crate::mcauth::csrf_ok(c.session, c.csrf) {
        return Err("csrf");
    }
    if !crate::actions::rate_ok(crate::mcauth::session_tag(c.session), c.now_ms) {
        return Err("rate limited: at most 20 writes a minute per session");
    }
    let (mut tb, mut vb, mut rb) = ([0u8; 192], [0u8; 192], [0u8; 192]);
    let (t, verdict, reason) = parse(
        crate::httpreq::form_get(body, "target", &mut tb).unwrap_or(""),
        crate::httpreq::form_get(body, "verdict", &mut vb).unwrap_or(""),
        crate::httpreq::form_get(body, "reason", &mut rb).unwrap_or(""),
    )?;
    // the target must be something this boot shows the owner
    let (tkind, kind, seq) = match t {
        Target::Detection(n) => (lt::T_DETECTION, "detection", st.label_has_detection(n).then_some(n)),
        Target::Incident(ip) => (lt::T_INCIDENT, "incident", st.label_incident_seq(ip)),
    };
    let seq = seq.ok_or("unknown target")?;
    let id = target_id(epoch(), seq).filter(|&i| i != 0).ok_or("unknown target")?;
    let (ts, clock) = label_time(st.epoch_at_ms(c.now_ms), crate::clock::ticks() / crate::clock::freq().max(1));
    match crate::graphhost::label(tkind, id, verdict, reason, ts) {
        Some(true) => Ok(Stored { kind, id, seq, clock }),
        Some(false) => Err("the graph server refused the label"),
        None => Err("the graph server is not available"),
    }
}

/// `[P-graphlabel]` (QEMU): the id scheme, the closed lists, and the command itself against the hosted server.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    let ids = target_id(3, 7) == Some(3 << 48 | 7) && target_id(0xffff, 0) == Some(0xffff << 48) && target_id(1, 1 << 48).is_none();
    let e0 = epoch();
    set_boots(0);
    let unset = epoch() == e0;
    set_boots(1);
    let first = epoch() == 1;
    set_boots(65_534);
    let last = epoch() == 65_534;
    set_boots(65_535);
    let wraps = epoch() == 1;
    unsafe { EPOCH = e0 };
    let good = parse("det:heqk:12", "wrong", "own_device") == Ok((Target::Detection(12), lt::V_WRONG, lt::R_OWN_DEVICE))
        && parse("inc:heqk:10.99.0.20", "right", "real_attack") == Ok((Target::Incident(0x0a63_0014), lt::V_RIGHT, lt::R_REAL_ATTACK))
        && parse("det:heqk:0", "unsure", "other").is_ok();
    let bad = [("det:heqk:", "right", "other"), ("det:heqk:-1", "right", "other"), ("det:heqk:1x", "right", "other"), ("det:other:1", "right", "other"),
        ("inc:heqk:10.99.0", "right", "other"), ("inc:heqk:10.99.0.256", "right", "other"), ("inc:heqk:0.0.0.0", "right", "other"),
        ("det:heqk:1", "maybe", "other"), ("det:heqk:1", "right", "because"), ("det:heqk:1", "right", ""), ("", "right", "other")]
        .iter().all(|(t, v, r)| parse(t, v, r).is_err());
    // no session: refused before anything is read (the HTTP layer answers 401 before this; here, the guard itself)
    let c = crate::actionapi::Ctx { session: None, origin: "", host: "", csrf: "", now_ms: 0 };
    let no_session = matches!(submit(&c, b"target=det:heqk:1&verdict=right&reason=other", crate::mcserve::state()), Err("no owner session"));
    // the command: a label is stored, a relabel replaces it, a value off the lists is refused and counted
    let before = crate::graphhost::labels();
    let id = target_id(epoch(), 41).unwrap_or(1);
    let stored = crate::graphhost::label(lt::T_DETECTION, id, lt::V_WRONG, lt::R_TEST_TRAFFIC, 10) == Some(true);
    let again = crate::graphhost::label(lt::T_DETECTION, id, lt::V_RIGHT, lt::R_REAL_ATTACK, 11) == Some(true);
    let refused = crate::graphhost::label(lt::T_DETECTION, id, 9, lt::R_OTHER, 12) == Some(false);
    let after = crate::graphhost::labels();
    let counted = matches!((before, after), (Some(b), Some(a)) if a.total == b.total + 1 && a.replaced == b.replaced + 1 && a.refused == b.refused + 1);
    // the stored label as the rows show it: read once, found by kind and sequence, nothing outside a request
    let unshown = shown(lt::T_DETECTION, 41).is_none();
    show_begin();
    let seen = shown(lt::T_DETECTION, 41) == Some(("right", "real_attack", 11, false)) && shown(lt::T_INCIDENT, 41).is_none() && shown(lt::T_DETECTION, 42).is_none();
    show_end();
    let showed = unshown && seen && shown(lt::T_DETECTION, 41).is_none();
    let _ = crate::graphhost::forget(); // leave the live table as it was found: empty
    // the label's time: wall-clock seconds from the floor on, else the seconds since start it is given
    let fl = crate::mcstate::NTP_FLOOR_UNIX;
    let time = label_time(90_000, 77) == (77, false) && label_time(fl * 1000 - 1, 77) == (77, false) && label_time(fl * 1000 + 5_999, 77) == (fl as u32 + 5, true)
        && label_time((u32::MAX as u64 + 1) * 1000, 77) == (77, false) && !time_is_clock(77) && time_is_clock(fl as u32);
    let stable = stable_selftest();
    let pass = ids && unset && first && last && wraps && good && bad && no_session && stored && again && refused && counted && showed && time && stable;
    arch_aarch64::_print(format_args!(
        " [P-graphlabel] {} — ADR 0089 D6 the owner's label route (bench): id = epoch << 48 | sequence={} | epoch from the boot counter: none keeps {:#x}={} first boot 1={} 65534={} then wraps to 1={} | detection and incident targets parsed={} 11 malformed or off-list requests refused={} | no owner session refused before any read={} | CMD_LABEL stored={} relabel replaces={} off-list value refused={} counts moved by exactly that={} | a stored label read once and found by kind and sequence, nothing shown outside a request={} | time: wall-clock seconds from 2026-01-01 on, else seconds since start={} | an incident keeps its first sequence number when the ring overwrites that detection, also when its own detection overwrites it; a source with nothing left in the ring starts again={}\n",
        if pass { "PASS" } else { "FAIL" }, ids, EPOCH_NOT_KEPT, unset, first, last, wraps, good, bad, no_session, stored, again, refused, counted, showed, time, stable
    ));
    pass
}

/// An incident's sequence number over a ring that wraps, on a state of its own (no server needed).
#[cfg(not(feature = "cm5"))]
#[inline(never)]
fn stable_selftest() -> bool {
    use crate::mcstate::DET_CAP;
    let mut t = crate::mcstate::McState::new();
    t.set_clock(0, 0, 1000);
    let (a, b) = (0x0a63_0014u32, 0x0a63_0015u32);
    let push = |t: &mut crate::mcstate::McState, src: u32, rule_id: u16, n: usize| {
        for _ in 0..n.min(DET_CAP) {
            t.push_event(&crate::events::Event { ts: 0, src, rule_id, severity: 5, verdict: 1, class: 0, dst: 0x0a63_0001, dport: 22 });
        }
    };
    // 1. A is detected (0), then B 200 times (1..=200), A again (201), B 100 times (202..=301): the ring holds
    //    46..=301, so A's first detection is overwritten and its second is not
    push(&mut t, a, 113, 1);
    let at_first = t.label_incident_seq(a) == Some(0);
    push(&mut t, b, 113, 200);
    push(&mut t, a, 113, 1);
    push(&mut t, b, 113, 100);
    let wrapped = !t.label_has_detection(0) && t.label_has_detection(201) && t.label_incident_seq(a) == Some(0) && t.label_incident_seq(b) == Some(1);
    // 2. B alone fills the ring (302..=557): A has no incident; detected again (558), A starts with that number
    push(&mut t, b, 113, DET_CAP);
    let gone = t.label_incident_seq(a).is_none();
    push(&mut t, a, 113, 1);
    let restarted = t.label_incident_seq(a) == Some(558);
    // 3. B 255 times (559..=813): A's only detection is the oldest in the ring; A's next one (814) overwrites it
    //    and keeps its number
    push(&mut t, b, 113, DET_CAP - 1);
    push(&mut t, a, 113, 1);
    let own_overwrite = !t.label_has_detection(558) && t.label_has_detection(814) && t.label_incident_seq(a) == Some(558) && t.label_incident_seq(b) == Some(1);
    // 4. a MAC-hash rule's source is no incident; address 0 is none
    push(&mut t, 0x0c00_0001, 121, 1);
    let none = t.label_incident_seq(0x0c00_0001).is_none() && t.label_incident_seq(0).is_none();
    at_first && wrapped && gone && restarted && own_overwrite && none
}
