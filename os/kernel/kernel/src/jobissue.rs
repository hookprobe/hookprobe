// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0071 P5, decision D4 (os/conductor/WORKER_CORE_SYNC.md): the JOB ISSUER. From one kernel detection and the
//! flows of the same device it builds the evidence window, renders it with the Conductor's own
//! `neuro_contract::cards::build_window` (Neuro's card contract, unchanged) and encodes the job the harness's
//! `CMD_LOAD` takes (`conductor_core::job` layout: the window's context in the job's `context` field, no evidence
//! cards, no tools: the explainer turn).
//!
//! **Observe-only by construction** (ADR 0023, the kernel session's condition): the issuer READS a detection and a
//! flow snapshot and WRITES job bytes. It has no path to a verdict, a drop, a rule or the packet path; what comes
//! back from a model is evidence for the operator. It is rate-limited ([`Gate`]: one job per rule and device per
//! hour, at most 12 an hour, the alert hook's policy), and a window with no fact card gives no job (a model asked
//! about nothing cites nothing; NEURO_ALIGNMENT.md).
//!
//! **Known gap, said plainly:** the NAT flow table keeps no TCP state, so `rst` (no reply / reset) is always false
//! here; Neuro's mapping (`S0`/`REJ` -> rst) needs connection state the table does not have yet. DNS groups,
//! behaviour records and the baseline pairs are not fed either (the kernel has no pair baseline). The window is
//! therefore the flows + the detection only; the cards say no more than that.
//!
//! All working memory is one static workspace (the kernel heap is a bump allocator: nothing may be allocated per
//! job). The strings the cards borrow live in its arena, rebuilt for each job.

use conductor_core::job::{self, Verdict};
use neuro_contract::cards::{self, Alias, Card, Detection, Fan, Flow, Scratch, Window};
use neuro_contract::Out;

/// What the issuer needs of a detection (from `mcstate::Det` on a device).
#[derive(Clone, Copy, Debug)]
pub struct DetIn {
    pub rule_id: u16,
    pub src: u32,
    pub dst: u32,
    pub dport: u16,
    pub ts_ms: u64,
}

/// What the issuer needs of a flow (from `nat::FlowView` on a device; times in ms).
#[derive(Clone, Copy, Debug)]
pub struct FlowIn {
    pub src: u32,
    pub dst: u32,
    pub dport: u16,
    pub bytes_out: u64,
    pub first_ms: u64,
}

/// Why no job was issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The gate held it back (same rule and device within the hour, or the hourly cap).
    RateLimited,
    /// The window has no fact card: nothing for a model to explain.
    NoEvidence,
    /// The window did not fit the workspace or the card contract refused it (never a truncated context).
    Window,
    /// The job did not fit `CMD_LOAD`'s input.
    Encode,
}

/// The flows one window may carry (per device, newest first).
pub const MAX_FLOWS: usize = 64;
const ARENA: usize = 4096;
const CARDS: usize = 192;
const FANS: usize = 64;
const ALIASES: usize = 256;
/// `CMD_LOAD`'s input is env ‖ job; the job gets what env leaves.
pub const JOB_MAX: usize = hal::conductorabi::IN_MAX - hal::conductorabi::ENV_LEN;

/// The explainer's question (the mock's window job asks the same).
const INTENT: &[u8] = b"Assess this window.";
/// `DataClass::Address`: the context names hosts and addresses.
const CONTEXT_CLASS: u8 = 4;

// ------------------------------------------------------------------------------------------------ rate gate

const DEDUPE_MS: u64 = 3_600_000;
const MAX_PER_HOUR: u32 = 12;
const SLOTS: usize = 64;

/// One job per (rule, device) per hour and at most `MAX_PER_HOUR` jobs an hour (`alerthook::Gate`'s policy, which is
/// what the operator already sees for alerts). Pure; the caller passes the time.
pub struct Gate {
    keys: [(u16, u32, u64); SLOTS],
    hour_start: u64,
    in_hour: u32,
}

impl Gate {
    pub const fn new() -> Self {
        Gate { keys: [(0, 0, 0); SLOTS], hour_start: 0, in_hour: 0 }
    }

    pub fn admit(&mut self, rule: u16, src: u32, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.hour_start) >= DEDUPE_MS {
            self.hour_start = now_ms;
            self.in_hour = 0;
        }
        if self.in_hour >= MAX_PER_HOUR {
            return false;
        }
        let live = |k: &(u16, u32, u64)| k.2 != 0 && now_ms.saturating_sub(k.2) < DEDUPE_MS;
        if self.keys.iter().any(|k| live(k) && k.0 == rule && k.1 == src) {
            return false;
        }
        // Take an expired slot, else the oldest.
        let mut at = 0;
        for (i, k) in self.keys.iter().enumerate() {
            if !live(k) {
                at = i;
                break;
            }
            if k.2 < self.keys[at].2 {
                at = i;
            }
        }
        self.keys[at] = (rule, src, now_ms.max(1));
        self.in_hour += 1;
        true
    }
}

// ------------------------------------------------------------------------------------------------ workspace

struct Workspace {
    arena: [u8; ARENA],
    used: usize,
    flows: [Flow<'static>; MAX_FLOWS],
    cards: [Card; CARDS],
    fans: [Fan<'static>; FANS],
    aliases: [Alias<'static>; ALIASES],
    ctx: [u8; conductor_core::limits::MAX_CONTEXT],
    job: [u8; JOB_MAX],
}

static mut WS: Workspace = Workspace {
    arena: [0; ARENA],
    used: 0,
    flows: [Flow::new(0, "", "", 0, 0, false); MAX_FLOWS],
    cards: [Card::EMPTY; CARDS],
    fans: [Fan::EMPTY; FANS],
    aliases: [Alias::EMPTY; ALIASES],
    ctx: [0; conductor_core::limits::MAX_CONTEXT],
    job: [0; JOB_MAX],
};

/// Append `s` to the arena and hand back a `'static` view of it. Sound because the workspace is only touched by one
/// `issue` call at a time (core 0) and every view is dropped before the next call resets the arena.
fn intern(ws: &mut Workspace, parts: &[&[u8]]) -> Option<&'static str> {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    let start = ws.used;
    if start + n > ARENA {
        return None;
    }
    for p in parts {
        ws.arena[ws.used..ws.used + p.len()].copy_from_slice(p);
        ws.used += p.len();
    }
    let bytes = unsafe { core::slice::from_raw_parts(ws.arena.as_ptr().add(start), n) };
    core::str::from_utf8(bytes).ok()
}

fn dec(mut v: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &buf[i..]
}

fn ip(ws: &mut Workspace, a: u32) -> Option<&'static str> {
    let o = a.to_be_bytes();
    let (mut b0, mut b1, mut b2, mut b3) = ([0u8; 20], [0u8; 20], [0u8; 20], [0u8; 20]);
    let (s0, s1, s2, s3) = (dec(o[0].into(), &mut b0), dec(o[1].into(), &mut b1), dec(o[2].into(), &mut b2), dec(o[3].into(), &mut b3));
    intern(ws, &[s0, b".", s1, b".", s2, b".", s3])
}

/// The job encoder: `conductor_core::job`'s layout (job.rs, `decode_into`), little-endian, context instead of cards.
struct W<'b> {
    b: &'b mut [u8],
    n: usize,
}

impl W<'_> {
    fn put(&mut self, s: &[u8]) -> Option<()> {
        let end = self.n.checked_add(s.len())?;
        self.b.get_mut(self.n..end)?.copy_from_slice(s);
        self.n = end;
        Some(())
    }
}

/// Encode the explainer job for a window's context.
fn encode(out: &mut [u8], job_id: [u8; 16], model: &[u8; 32], ctx: &[u8]) -> Option<usize> {
    let mut w = W { b: out, n: 0 };
    w.put(&job_id)?;
    w.put(model)?;
    // tools 0 (explainer), l0 Suspicious (a detection was raised), steps 1, cache_scope, offload, energy
    w.put(&[0, Verdict::Suspicious as u8, 1, 0, 0, 0])?;
    w.put(&[0; 16])?; // affinity
    for v in [0u32, 0, 4096, 60_000, 20_000] {
        // slo_ttft, slo_tpot, out_total, compute_total, per_call
        w.put(&v.to_le_bytes())?;
    }
    w.put(&1_000_000u64.to_le_bytes())?; // deadline (ms)
    w.put(&(INTENT.len() as u16).to_le_bytes())?;
    w.put(INTENT)?;
    w.put(&[0])?; // no evidence cards
    w.put(&[CONTEXT_CLASS])?;
    w.put(&(ctx.len() as u16).to_le_bytes())?;
    w.put(ctx)?;
    Some(w.n)
}

/// The rule's catalogue entry as the card contract wants it (operator rule id, message, category, MITRE, severity).
pub struct RuleText {
    pub id: u32,
    pub msg: &'static str,
    pub category: &'static str,
    pub mitre: &'static str,
    pub severity: u8,
}

/// Issue the explainer job for `det`. `flows`: the flow snapshot (any devices; only `det.src`'s are used, newest
/// first, at most `MAX_FLOWS`). `rule`: the catalogue text for `det.rule_id`. `model`: the digest the node serves.
/// Returns the job bytes (valid until the next call) and the number of cards in the context.
pub fn issue(gate: &mut Gate, det: &DetIn, rule: &RuleText, flows: &[FlowIn], model: &[u8; 32], now_ms: u64) -> Result<(&'static [u8], u32), Skip> {
    if !gate.admit(det.rule_id, det.src, now_ms) {
        return Err(Skip::RateLimited);
    }
    // SAFETY: core 0 only, one call at a time (see `intern`).
    let ws = unsafe { &mut *core::ptr::addr_of_mut!(WS) };
    ws.used = 0;
    // The device's flows, newest first.
    let mut picked = [usize::MAX; MAX_FLOWS];
    let mut n = 0;
    for (i, f) in flows.iter().enumerate().rev() {
        if f.src == det.src && n < MAX_FLOWS {
            picked[n] = i;
            n += 1;
        }
    }
    let src = ip(ws, det.src).ok_or(Skip::Window)?;
    for (k, &i) in picked[..n].iter().enumerate() {
        let f = flows[i];
        let dst = ip(ws, f.dst).ok_or(Skip::Window)?;
        let t = (f.first_ms % 86_400_000) as u32;
        ws.flows[k] = Flow::new(t, src, dst, f.dport.into(), f.bytes_out.min((1 << 53) - 1), false);
    }
    let mut idb = [0u8; 20];
    let id = intern(ws, &[dec(rule.id.into(), &mut idb)]).ok_or(Skip::Window)?;
    let ddst = if det.dst == 0 { "" } else { ip(ws, det.dst).ok_or(Skip::Window)? };
    let dets = [Detection { id, src, dst: ddst, port: det.dport.into(), category: rule.category, mitre: rule.mitre, severity: rule.severity.into(), rule_msg: rule.msg }];
    let (flows_ws, cards_ws, fans_ws, aliases_ws, ctx_ws) = (&mut ws.flows, &mut ws.cards, &mut ws.fans, &mut ws.aliases, &mut ws.ctx);
    let mut no_dns: [cards::Dns<'static>; 0] = [];
    let window = Window { flows: &mut flows_ws[..n], dns: &mut no_dns, detections: &dets, behaviour: &[], baseline_pairs: &[], baseline_suffixes: &[] };
    let mut scratch = Scratch { cards: &mut cards_ws[..], fans: &mut fans_ws[..], aliases: &mut aliases_ws[..] };
    let mut out = Out::new(&mut ctx_ws[..]);
    let built = cards::build_window(window, cards::BUDGET, &mut scratch, &mut out).map_err(|_| Skip::Window)?;
    let ctx_len = out.n;
    if built.cards == 0 || ctx_len == 0 {
        return Err(Skip::NoEvidence);
    }
    // job id: rule, device and time, so a retried job is recognisable and two different alerts never share one.
    let mut job_id = [0u8; 16];
    job_id[..2].copy_from_slice(&det.rule_id.to_le_bytes());
    job_id[2..6].copy_from_slice(&det.src.to_le_bytes());
    job_id[6..14].copy_from_slice(&det.ts_ms.to_le_bytes());
    let ctx = &ws.ctx[..ctx_len];
    let len = encode(&mut ws.job[..], job_id, model, ctx).ok_or(Skip::Encode)?;
    let bytes = unsafe { core::slice::from_raw_parts(ws.job.as_ptr(), len) };
    Ok((bytes, built.cards))
}

/// `[P-jobissue]` (QEMU): a behaviour-change detection on one device with that device's flows (and another device's,
/// which must not appear) gives a job the Conductor's own `JobSpec` decoder accepts: explainer turn (no tools), its
/// context in place of cards, F-lines in order, the detection and the device's peers named, the other device absent,
/// within `CMD_LOAD`. The gate holds back the same rule and device within the hour and lets another device through.
pub fn selftest() -> bool {
    static mut SPEC: job::JobSpec = job::JobSpec::EMPTY;
    let dev = u32::from_be_bytes([192, 168, 50, 220]);
    let other = u32::from_be_bytes([192, 168, 50, 7]);
    let peer = |d: u8| u32::from_be_bytes([198, 51, 100, d]);
    let mut flows = [FlowIn { src: 0, dst: 0, dport: 0, bytes_out: 0, first_ms: 0 }; 10];
    for (i, f) in flows.iter_mut().enumerate() {
        let mine = i % 5 != 4;
        *f = FlowIn { src: if mine { dev } else { other }, dst: peer(if mine { 17 } else { 99 }), dport: if mine { 443 } else { 22 }, bytes_out: 1200 + i as u64, first_ms: 3_600_000 + 300_000 * i as u64 };
    }
    let det = DetIn { rule_id: 128, src: dev, dst: peer(17), dport: 443, ts_ms: 7_200_000 };
    let rule = RuleText { id: 1_200_128, msg: "Device behaviour change: a new destination pattern", category: "behaviour_change", mitre: "T1071", severity: 3 };
    let model = [0x66u8; 32];
    let mut gate = Gate::new();
    let first = issue(&mut gate, &det, &rule, &flows, &model, 10_000);
    let (decoded, shape, named, absent, fits, cards) = match first {
        Ok((bytes, cards)) => {
            let spec = unsafe { &mut *core::ptr::addr_of_mut!(SPEC) };
            let dec = spec.decode_into(bytes).is_ok();
            let ctx = spec.context.as_slice();
            let has = |needle: &[u8]| ctx.windows(needle.len()).any(|w| w == needle);
            if !(has(b"det=behaviour_change[T1071,sev3,") && has(b"198.51.100.17")) {
                kprint!(" jobissue: context was: {}\n", core::str::from_utf8(&ctx[..ctx.len().min(400)]).unwrap_or("?"));
            }
            (
                dec && spec.tools_granted == 0 && spec.n_evidence == 0 && spec.l0 == Verdict::Suspicious as u8,
                ctx.starts_with(b"F1 "),
                has(b"det=behaviour_change[T1071,sev3,") && has(b"198.51.100.17"),
                !has(b"192.168.50.7") && !has(b"198.51.100.99"),
                bytes.len() <= JOB_MAX,
                cards,
            )
        }
        Err(_) => (false, false, false, false, false, 0),
    };
    let again = issue(&mut gate, &det, &rule, &flows, &model, 20_000);
    let other_dev = issue(&mut gate, &DetIn { src: other, dst: peer(99), dport: 22, ..det }, &rule, &flows, &model, 30_000);
    let gated = again.err() == Some(Skip::RateLimited) && other_dev.is_ok();
    let pass = decoded && shape && named && absent && fits && gated;
    kprint!(
        " [P-jobissue] {} ADR 0071 D4 job issuer (observe-only, rate-limited): a behaviour-change detection + the device's flows -> the Conductor's card contract (cards::build_window, {} card(s)) -> a CMD_LOAD job the Conductor's JobSpec decoder accepts (explainer turn, no tools, context in place of cards)={} F-lines in order={} detection + peer named={} other device absent={} fits CMD_LOAD={} | same rule+device within the hour held back, another device let through={} (rst not derivable: the flow table keeps no TCP state)\n",
        if pass { "PASS" } else { "FAIL" }, cards, decoded, shape, named, absent, fits, gated
    );
    pass
}
