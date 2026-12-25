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
//! boot (`det:heqk:<n>`), and an incident is named by its FIRST detection still in the ring, sent with kind
//! incident. `epoch` tells boots apart (see `set_boots`). The label table lives in the server's memory: a label is
//! kept until restart, and the answer says so.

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
        Target::Incident(ip) => (lt::T_INCIDENT, "incident", st.label_first_detection_of(ip)),
    };
    let seq = seq.ok_or("unknown target")?;
    let id = target_id(epoch(), seq).filter(|&i| i != 0).ok_or("unknown target")?;
    let ts = (crate::clock::ticks() / crate::clock::freq().max(1)) as u32;
    match crate::graphhost::label(tkind, id, verdict, reason, ts) {
        Some(true) => Ok(Stored { kind, id, seq }),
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
    let _ = crate::graphhost::forget(); // leave the live table as it was found: empty
    let pass = ids && unset && first && last && wraps && good && bad && no_session && stored && again && refused && counted;
    arch_aarch64::_print(format_args!(
        " [P-graphlabel] {} — ADR 0089 D6 the owner's label route (bench): id = epoch << 48 | sequence={} | epoch from the boot counter: none keeps {:#x}={} first boot 1={} 65534={} then wraps to 1={} | detection and incident targets parsed={} 11 malformed or off-list requests refused={} | no owner session refused before any read={} | CMD_LABEL stored={} relabel replaces={} off-list value refused={} counts moved by exactly that={}\n",
        if pass { "PASS" } else { "FAIL" }, ids, EPOCH_NOT_KEPT, unset, first, last, wraps, good, bad, no_session, stored, again, refused, counted
    ));
    pass
}
