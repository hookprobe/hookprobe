// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! PROPOSED kernel <-> el0-harness IO-page ABI, v0 (C0). It lives here, not in `os/kernel/hal`, because
//! C0 must not change the kernel; moving it into `hal` (as `hal::neuroabi` was) is a HomePods decision.
//!
//! Header (little-endian u32 words, like `hal::neuroabi`): MAGIC "HQCN", CMD, IN_LEN, STATUS, OUT_LEN.
//! IN starts at `IN_OFF`, OUT at `OUT_OFF`. One command per excursion; the harness state persists in .bss.

use crate::class::{OwnerPolicy, Tier};
use crate::place::{Env, WorkerInfo};
use crate::wire::Reader;

pub const MAGIC: u32 = u32::from_le_bytes(*b"HQCN");
pub const H_MAGIC: usize = 0;
pub const H_CMD: usize = 4;
pub const H_IN_LEN: usize = 8;
pub const H_STATUS: usize = 12;
pub const H_OUT_LEN: usize = 16;
pub const IN_OFF: usize = 0x40;
pub const IN_MAX: usize = 0x2800;
pub const OUT_OFF: usize = IN_OFF + IN_MAX;
pub const OUT_MAX: usize = 0x2800;
pub const IO_SIZE: usize = OUT_OFF + OUT_MAX;

/// IN = env ‖ job bytes. Resets the harness.
pub const CMD_LOAD: u32 = 1;
/// IN = encoded event (tag u8 + fields). OUT = encoded actions.
pub const CMD_EVENT: u32 = 2;
/// IN = env2 ‖ job bytes: as [`CMD_LOAD`], with an environment that also states this device's own worker
/// core (KR-11, agreed 2026-12-07). Resets the harness.
pub const CMD_LOAD2: u32 = 3;

pub const ST_OK: u32 = 0;
pub const ST_BAD_INPUT: u32 = 1;
pub const ST_PANIC: u32 = 0xdead;

pub const ENV_LEN: usize = 32 + 4 + 3 * (1 + 32 + 16 + 1 + 1);
/// The environment of [`CMD_LOAD2`]: the [`ENV_LEN`] bytes, then the local slot in the same form.
pub const ENV2_LEN: usize = ENV_LEN + (1 + 32 + 16 + 1 + 1);

/// env = device_pk[32] policy[4 bytes: remote, tiers, fp_p1, addr_p1]
/// then for tiers 1..=3: present u8, pk[32], egress[16], available u8, idle u8.
pub fn decode_env(b: &[u8]) -> Option<Env> {
    let r = &mut Reader::new(b);
    let device_pk = r.arr()?;
    let flag = |r: &mut Reader| -> Option<bool> {
        match r.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    };
    let remote_enabled = flag(r)?;
    let tiers = r.u8()?;
    if tiers & !Tier::ALL_BITS != 0 {
        return None;
    }
    let policy = OwnerPolicy {
        remote_enabled,
        tiers,
        fingerprints_p1: flag(r)?,
        addresses_p1: flag(r)?,
    };
    let mut workers = [WorkerInfo::EMPTY; Tier::SLOTS];
    for slot in workers.iter_mut().skip(1) {
        *slot = WorkerInfo { present: flag(r)?, public_key: r.arr()?, egress_policy_id: r.arr()?, available: flag(r)?, idle: flag(r)? };
    }
    r.done().then_some(Env { device_pk, policy, workers })
}

// ------------------------------------------------------------------ events in, actions out

use crate::cap::{HpExec, BODY_LEN};
use crate::harness::{Action, Actions, Event, Harness, Outcome};
use crate::ledger::RECORD_LEN;
use crate::tools::ToolCall;
use crate::wire::Writer;

/// `now_ms` is the device's uptime in milliseconds (heqk: the supervisor's clock), the same clock for every job. A
/// job's `Budget::deadline_ms` is an absolute time on it, so the issuer writes now plus its limit.
///
/// IN of CMD_EVENT: tag u8, now_ms u64, then per tag:
/// 1 Start · 2 SessionOpened tier u8 binding[32] · 3 SessionFailed · 4 Signed len u16 blob · 5 SignRefused u16
/// · 6 Frame len u16 bytes · 7 ToolResult class u8 len u16 data · 8 ToolFailed · 9 Tick · 10 Cancel
/// · 11 ToolOutcome class u8 finding u8 len u16 data (`tools::Finding`; 7 is this with finding none)
pub fn decode_event(b: &[u8]) -> Option<(u64, Event<'_>)> {
    let r = &mut Reader::new(b);
    let tag = r.u8()?;
    let now = r.u64()?;
    let ev = match tag {
        1 => Event::Start,
        2 => Event::SessionOpened { tier: r.u8()?, binding: r.arr()? },
        3 => Event::SessionFailed,
        4 => {
            let n = usize::from(r.u16()?);
            Event::Signed(r.take(n)?)
        }
        5 => Event::SignRefused(r.u16()?),
        6 => {
            let n = usize::from(r.u16()?);
            Event::Frame(r.take(n)?)
        }
        7 => {
            let class = r.u8()?;
            let n = usize::from(r.u16()?);
            Event::ToolResult { class, data: r.take(n)? }
        }
        8 => Event::ToolFailed,
        9 => Event::Tick,
        10 => Event::Cancel,
        11 => {
            let (class, finding) = (r.u8()?, r.u8()?);
            let n = usize::from(r.u16()?);
            Event::ToolOutcome { class, finding, data: r.take(n)? }
        }
        _ => return None,
    };
    r.done().then_some((now, ev))
}

/// One tool call: kind u8 (1 evidence.get, 2 flows.count, 3 investigation), then for 1 and 2 `ev u16 hours u8`,
/// for 3 `tool u8 minutes u16 policy u8 alias_len u8 alias` (the entity as the alias the provider was shown).
fn put_call(w: &mut Writer, c: ToolCall, h: &Harness) -> Option<()> {
    match c {
        ToolCall::EvidenceGet { ev } => {
            w.u8(1)?;
            w.u16(ev)?;
            w.u8(0)
        }
        ToolCall::FlowCount { ev, hours } => {
            w.u8(2)?;
            w.u16(ev)?;
            w.u8(hours)
        }
        ToolCall::Investigate { tool, entity, minutes, policy } => {
            let alias = h.entity(entity)?;
            w.u8(3)?;
            w.u8(tool)?;
            w.u16(minutes)?;
            w.u8(policy)?;
            w.u8(u8::try_from(alias.len()).ok()?)?;
            w.put(alias)
        }
    }
}

/// OUT of CMD_EVENT: n u8, then each action (tag u8 + fields), then the payload the actions refer to:
/// after a Sign, the sign request as an HP-EXEC body with zero authority fields and expiry = ttl; after a
/// Send, the bytes to send; after a verified Finished, the shown answer ([`decode_shown`]); after an
/// investigation's Finished, its steps ([`decode_steps`]). `payload_len u16` precedes it (0 = none).
pub fn encode_output(acts: &Actions, h: &Harness, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    w.u8(u8::try_from(acts.len()).ok()?)?;
    let mut sign = false;
    let mut send = false;
    let mut shown = false;
    let mut steps = false;
    for a in acts.iter() {
        match *a {
            Action::OpenSession { tier } => {
                w.u8(1)?;
                w.u8(tier as u8)?;
            }
            Action::CloseSession { tier } => {
                w.u8(9)?;
                w.u8(tier as u8)?;
            }
            Action::Sign => {
                w.u8(2)?;
                sign = true;
            }
            Action::StartLease { tier, until_ms, egress_policy_id } => {
                w.u8(3)?;
                w.u8(tier as u8)?;
                w.u64(until_ms)?;
                w.put(&egress_policy_id)?;
            }
            Action::EndLease { tier } => {
                w.u8(4)?;
                w.u8(tier as u8)?;
            }
            Action::Send => {
                w.u8(5)?;
                send = true;
            }
            Action::RunTool(c) => {
                w.u8(6)?;
                put_call(&mut w, c, h)?;
            }
            // 10: stage as a proposal for the owner; never applied.
            Action::Propose(c) => {
                w.u8(10)?;
                put_call(&mut w, c, h)?;
            }
            Action::Ledger(rec) => {
                w.u8(7)?;
                let mut b = [0u8; RECORD_LEN];
                rec.encode(&mut b);
                w.put(&b)?;
            }
            Action::Finished(o) => {
                w.u8(8)?;
                let (kind, code, st, shown_v, l0, model) = match o {
                    Outcome::Verified(v) => (1u8, v.finding as u16, v.status as u8, v.shown_verdict.map_or(0, |x| x as u8), u8::from(v.l0_decided), v.model_verdict.map_or(0, |x| x as u8)),
                    Outcome::Rejected(v) => (2, v as u16, 1, 0, 0, 0),
                    Outcome::Refused(r) => (3, r as u16, 0, 0, 0, 0),
                    Outcome::Aborted(a) => (4, a as u16, 0, 0, 0, 0),
                    Outcome::Investigated(i) => (5, i as u16, 0, 0, 0, 0),
                };
                w.u8(kind)?;
                w.u16(code)?;
                w.put(&[st, shown_v, l0, model])?;
                shown = kind == 1;
                // An investigation that was cut short (a lookup failed, the deadline) still did what it did.
                steps = kind == 5 || kind == 4;
            }
        }
    }
    if sign {
        let req = *h.sign_request()?;
        let body = HpExec {
            version: crate::cap::VERSION,
            capability_id: [0; 16],
            device_identity: [0; 32],
            req,
            counter: 0,
            not_before_ms: 0,
            expiry_ms: req.ttl_ms,
            revocation_epoch: 0,
            nonce: [0; 16],
            cache_salt: [0; 32],
        };
        let mut b = [0u8; BODY_LEN];
        body.encode(&mut b)?;
        w.u16(u16::try_from(BODY_LEN).ok()?)?;
        w.put(&b)?;
    } else if send {
        let tx = h.tx();
        w.u16(u16::try_from(tx.len()).ok()?)?;
        w.put(tx)?;
    } else if let (true, Some(sh)) = (shown, h.shown()) {
        let at = w.len();
        w.u16(0)?;
        put_shown(&mut w, sh, h)?;
        let len = u16::try_from(w.len().checked_sub(at)?.checked_sub(2)?).ok()?;
        w.patch_u16(at, len)?;
    } else if steps && !h.sequence().is_empty() {
        // After an investigation's end: its steps, in the fixed words of `Harness::write_sequence`.
        let at = w.len();
        w.u16(0)?;
        w.u8(crate::view::STEPS_V1)?;
        let mut text = [0u8; crate::view::STEPS_MAX];
        let n = h.write_sequence(&mut text)?;
        w.put(text.get(..n)?)?;
        let len = u16::try_from(w.len().checked_sub(at)?.checked_sub(2)?).ok()?;
        w.patch_u16(at, len)?;
    } else {
        w.u16(0)?;
    }
    Some(w.len())
}

/// Read the payload of an investigation's `Finished` (kind 5, or kind 4 when it was cut short): the steps as text, one line per model call
/// (`Harness::write_sequence`). It came from EL0, so it is taken only if it is what that function can write:
/// printable ASCII, every line beginning `call ` and a digit, at most `MAX_STEPS` lines, nothing after the
/// last newline. Anything else is `None` and the host shows the ending without its steps.
pub fn decode_steps(b: &[u8]) -> Option<&[u8]> {
    let (&v, text) = b.split_first()?;
    if v != crate::view::STEPS_V1 || text.is_empty() || text.len() > crate::view::STEPS_MAX || text.last() != Some(&b'\n') {
        return None;
    }
    let mut lines = 0usize;
    for line in text.split(|&c| c == b'\n') {
        if line.is_empty() {
            continue;
        }
        lines = lines.checked_add(1)?;
        let rest = line.strip_prefix(b"call ")?;
        if !rest.first()?.is_ascii_digit() || !line.iter().all(|&c| (0x20..0x7f).contains(&c)) || line.contains(&b'"') || line.contains(&b'\\') {
            return None;
        }
    }
    (lines >= 1 && lines <= usize::from(crate::limits::MAX_STEPS) && text.iter().filter(|&&c| c == b'\n').count() == lines).then_some(text)
}

/// The payload after a `Finished` of kind 1 (verified): what the owner may be shown of the answer.
/// `view::SHOWN_V1, severity, next_step, confidence, n_cites, cites u16 each, n_entities, (len u8, alias) each,
/// summary_len u16, summary`. The summary is the text after guards E and G; the aliases are the request's own.
fn put_shown(w: &mut Writer, sh: &crate::harness::Shown, h: &Harness) -> Option<()> {
    w.u8(crate::view::SHOWN_V1)?;
    w.put(&[sh.severity, sh.next_step, sh.confidence])?;
    w.u8(sh.n_cites)?;
    for &c in sh.cites() {
        w.u16(c)?;
    }
    w.u8(sh.n_entities)?;
    for &e in sh.entities() {
        let alias = h.entity(e)?;
        w.u8(u8::try_from(alias.len()).ok()?)?;
        w.put(alias)?;
    }
    let s = h.summary();
    w.u16(u16::try_from(s.len()).ok()?)?;
    w.put(s)
}

/// The shown-answer payload as the host reads it ([`decode_shown`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostShown<'a> {
    pub severity: u8,
    pub next_step: u8,
    pub confidence: u8,
    pub cites: [u16; crate::limits::MAX_CITES],
    pub n_cites: usize,
    pub entities: [&'a [u8]; neuro_contract::LIST_MAX as usize],
    pub n_entities: usize,
    pub summary: &'a [u8],
}

impl<'a> HostShown<'a> {
    pub fn cites(&self) -> &[u16] {
        self.cites.get(..self.n_cites).unwrap_or(&[])
    }
    pub fn entities(&self) -> &[&'a [u8]] {
        self.entities.get(..self.n_entities).unwrap_or(&[])
    }
}

/// Read the payload of a verified `Finished`. It came from EL0: every index is a member of the contract's
/// enums, the confidence is at most 100, every alias is a capital letter followed by digits, the summary is
/// inert text (`job::inert_text`), and nothing is left over. Anything else is `None`, and the host shows the
/// verdict without the answer.
pub fn decode_shown(b: &[u8]) -> Option<HostShown<'_>> {
    let r = &mut Reader::new(b);
    if r.u8()? != crate::view::SHOWN_V1 {
        return None;
    }
    let [severity, next_step, confidence]: [u8; 3] = r.arr()?;
    if usize::from(severity) >= neuro_contract::SEVERITIES.len() || usize::from(next_step) >= neuro_contract::NEXT_STEPS.len() || confidence > 100 {
        return None;
    }
    let mut out = HostShown { severity, next_step, confidence, cites: [0; crate::limits::MAX_CITES], n_cites: usize::from(r.u8()?), entities: [&[]; neuro_contract::LIST_MAX as usize], n_entities: 0, summary: &[] };
    let n_cites = out.n_cites;
    for slot in out.cites.get_mut(..n_cites)? {
        *slot = r.u16()?;
    }
    out.n_entities = usize::from(r.u8()?);
    let n_entities = out.n_entities;
    for slot in out.entities.get_mut(..n_entities)? {
        let n = usize::from(r.u8()?);
        let alias = r.take(n)?;
        let (head, digits) = alias.split_first()?;
        if n > crate::view::SHOWN_ALIAS_MAX || !head.is_ascii_uppercase() || digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        *slot = alias;
    }
    let n = usize::from(r.u16()?);
    out.summary = r.take(n)?;
    if n > crate::limits::MAX_SUMMARY || !crate::job::inert_text(out.summary) || !r.done() {
        return None;
    }
    Some(out)
}

// ------------------------------------------------------------------ the host side (the kernel)
//
// The kernel loads el0-harness and drives it through this ABI: it writes env ‖ job and events, and reads actions.
// These are the host's halves of the codecs above (requested by the kernel session for its harness host, ADR 0071
// D3), so the wire format has one definition; `conductor-mock/tests/abi_host.rs` round-trips every one of them
// against the harness-side code.

/// The environment of `CMD_LOAD2`: [`decode_env`]'s bytes, then this device's own worker core (`Tier::P0`,
/// slot 0) as present u8, pk[32], egress[16], available u8, idle u8. The local worker has no way out of the
/// device: an egress policy that is not all zero is refused, and so is a slot that is absent but not empty.
pub fn decode_env2(b: &[u8]) -> Option<Env> {
    let (remote, local) = b.split_at_checked(ENV_LEN)?;
    let mut env = decode_env(remote)?;
    let r = &mut Reader::new(local);
    let flag = |r: &mut Reader| -> Option<bool> {
        match r.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    };
    let w = WorkerInfo { present: flag(r)?, public_key: r.arr()?, egress_policy_id: r.arr()?, available: flag(r)?, idle: flag(r)? };
    if !r.done() || w.egress_policy_id != [0; 16] || (!w.present && w != WorkerInfo::EMPTY) {
        return None;
    }
    *env.workers.get_mut(Tier::P0.slot())? = w;
    Some(env)
}

/// The IN of CMD_LOAD2's first `ENV2_LEN` bytes: the inverse of [`decode_env2`].
pub fn encode_env2(e: &Env, out: &mut [u8; ENV2_LEN]) -> Option<()> {
    let (remote, local) = out.split_at_mut(ENV_LEN);
    encode_env(e, remote.try_into().ok()?)?;
    let wi = e.workers.get(Tier::P0.slot())?;
    let mut w = Writer::new(local);
    w.u8(u8::from(wi.present))?;
    w.put(&wi.public_key)?;
    w.put(&wi.egress_policy_id)?;
    w.u8(u8::from(wi.available))?;
    w.u8(u8::from(wi.idle))?;
    (w.len() == ENV2_LEN.checked_sub(ENV_LEN)?).then_some(())
}

/// The IN of CMD_LOAD's first `ENV_LEN` bytes: the inverse of [`decode_env`].
pub fn encode_env(e: &Env, out: &mut [u8; ENV_LEN]) -> Option<()> {
    let mut w = Writer::new(out);
    w.put(&e.device_pk)?;
    w.u8(u8::from(e.policy.remote_enabled))?;
    w.u8(e.policy.tiers)?;
    w.u8(u8::from(e.policy.fingerprints_p1))?;
    w.u8(u8::from(e.policy.addresses_p1))?;
    for wi in e.workers.iter().skip(1) {
        w.u8(u8::from(wi.present))?;
        w.put(&wi.public_key)?;
        w.put(&wi.egress_policy_id)?;
        w.u8(u8::from(wi.available))?;
        w.u8(u8::from(wi.idle))?;
    }
    (w.len() == ENV_LEN).then_some(())
}

/// The IN of CMD_EVENT: the inverse of [`decode_event`]. Returns the length written.
pub fn encode_event(now_ms: u64, ev: &Event, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    let bytes = |w: &mut Writer, b: &[u8]| -> Option<()> {
        w.u16(u16::try_from(b.len()).ok()?)?;
        w.put(b)
    };
    match *ev {
        Event::Start => {
            w.u8(1)?;
            w.u64(now_ms)?;
        }
        Event::SessionOpened { tier, binding } => {
            w.u8(2)?;
            w.u64(now_ms)?;
            w.u8(tier)?;
            w.put(&binding)?;
        }
        Event::SessionFailed => {
            w.u8(3)?;
            w.u64(now_ms)?;
        }
        Event::Signed(b) => {
            w.u8(4)?;
            w.u64(now_ms)?;
            bytes(&mut w, b)?;
        }
        Event::SignRefused(code) => {
            w.u8(5)?;
            w.u64(now_ms)?;
            w.u16(code)?;
        }
        Event::Frame(b) => {
            w.u8(6)?;
            w.u64(now_ms)?;
            bytes(&mut w, b)?;
        }
        Event::ToolResult { class, data } => {
            w.u8(7)?;
            w.u64(now_ms)?;
            w.u8(class)?;
            bytes(&mut w, data)?;
        }
        Event::ToolFailed => {
            w.u8(8)?;
            w.u64(now_ms)?;
        }
        Event::Tick => {
            w.u8(9)?;
            w.u64(now_ms)?;
        }
        Event::Cancel => {
            w.u8(10)?;
            w.u64(now_ms)?;
        }
        Event::ToolOutcome { class, finding, data } => {
            w.u8(11)?;
            w.u64(now_ms)?;
            w.u8(class)?;
            w.u8(finding)?;
            bytes(&mut w, data)?;
        }
    }
    Some(w.len())
}

/// A tool call as the host reads it from CMD_EVENT's OUT (see `put_call`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostCall<'a> {
    EvidenceGet { ev: u16 },
    FlowCount { ev: u16, hours: u8 },
    /// `alias` is the entity as the provider was shown it.
    Investigate { tool: u8, minutes: u16, policy: u8, alias: &'a [u8] },
}

/// One action as the host reads it from CMD_EVENT's OUT (tags as `encode_output` writes them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostAction<'a> {
    OpenSession { tier: u8 },
    CloseSession { tier: u8 },
    Sign,
    StartLease { tier: u8, until_ms: u64, egress_policy_id: [u8; 16] },
    EndLease { tier: u8 },
    Send,
    RunTool(HostCall<'a>),
    /// A proposal for the owner: the host stages it and never applies it (ADR 0053).
    Propose(HostCall<'a>),
    /// A ledger record (`ledger::RECORD_LEN` bytes, as `Record::encode` wrote them).
    Ledger(&'a [u8]),
    Finished { kind: u8, code: u16, status: u8, shown: u8, l0: u8, model: u8 },
}

/// CMD_EVENT's OUT as the host reads it: the actions in order, then the payload they refer to (the sign request's
/// HP-EXEC body after a Sign, the bytes to send after a Send; empty otherwise).
#[derive(Clone, Copy, Debug)]
pub struct HostOutput<'a> {
    pub actions: [Option<HostAction<'a>>; crate::harness::MAX_ACTIONS],
    pub n: usize,
    pub payload: &'a [u8],
}

fn get_call<'a>(r: &mut Reader<'a>) -> Option<HostCall<'a>> {
    Some(match r.u8()? {
        1 => {
            let ev = r.u16()?;
            r.u8()?;
            HostCall::EvidenceGet { ev }
        }
        2 => HostCall::FlowCount { ev: r.u16()?, hours: r.u8()? },
        3 => {
            let (tool, minutes, policy) = (r.u8()?, r.u16()?, r.u8()?);
            let n = usize::from(r.u8()?);
            HostCall::Investigate { tool, minutes, policy, alias: r.take(n)? }
        }
        _ => return None,
    })
}

/// Read CMD_EVENT's OUT: the inverse of [`encode_output`]. Everything here came from EL0, so every length is checked
/// and anything malformed or left over refuses the whole output (`None`).
pub fn decode_output(b: &[u8]) -> Option<HostOutput<'_>> {
    let r = &mut Reader::new(b);
    let n = usize::from(r.u8()?);
    if n > crate::harness::MAX_ACTIONS {
        return None;
    }
    let mut actions = [None; crate::harness::MAX_ACTIONS];
    for slot in actions.iter_mut().take(n) {
        *slot = Some(match r.u8()? {
            1 => HostAction::OpenSession { tier: r.u8()? },
            9 => HostAction::CloseSession { tier: r.u8()? },
            2 => HostAction::Sign,
            3 => HostAction::StartLease { tier: r.u8()?, until_ms: r.u64()?, egress_policy_id: r.arr()? },
            4 => HostAction::EndLease { tier: r.u8()? },
            5 => HostAction::Send,
            6 => HostAction::RunTool(get_call(r)?),
            10 => HostAction::Propose(get_call(r)?),
            7 => HostAction::Ledger(r.take(RECORD_LEN)?),
            8 => {
                let (kind, code) = (r.u8()?, r.u16()?);
                let [status, shown, l0, model]: [u8; 4] = r.arr()?;
                HostAction::Finished { kind, code, status, shown, l0, model }
            }
            _ => return None,
        });
    }
    let len = usize::from(r.u16()?);
    let payload = r.take(len)?;
    r.done().then_some(HostOutput { actions, n, payload })
}

// The largest IN (a Signed blob or a CHUNK frame plus header) and OUT (actions plus a full request frame)
// must fit their windows.
const _: () = assert!(crate::cap::SIGNED_LEN + 16 <= IN_MAX && crate::frame::RES_MAX + 16 <= IN_MAX);
const _: () = assert!(512 + crate::cap::SIGNED_LEN + crate::frame::REQ_MAX <= OUT_MAX);
