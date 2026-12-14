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
//! **Flows:** `rst` follows Neuro's mapping (Zeek `S0` / `REJ` -> rst: no reply, or a reset either way), from the
//! NAT table's per-mapping TCP flags and reply bytes ([`rst_of`], [`flows_from_nat`]). **Baseline pairs** come from
//! `pairbase` (pairs the device used before the learning horizon), so a habitual peer is not called `novel`.
//! **DNS** comes from `dnslog` (the device's queries Shield saw in the last hour, with NXDOMAIN marked), so the
//! cards can show DNS groups, NXDOMAIN share and label entropy. **Behaviour** records (the temporal engine's deviating
//! device-hours, `neuro.rs`, keyed by MAC) are passed in by the caller as [`BehIn`] with the device's IPv4 already
//! resolved from its DHCP lease; the issuer turns them into the contract's records with Neuro's driver names.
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
    /// No reply, or a reset either way (see [`rst_of`]).
    pub rst: bool,
}

/// Neuro's connection-state mapping for one NAT mapping: Zeek `S0` (no reply) and `REJ` (reset) count as `rst`.
/// TCP: no SYN-ACK and nothing back, or a RST either way. UDP / other: nothing came back.
pub fn rst_of(proto: u8, bytes_in: u64, tcp: u8) -> bool {
    use arch_aarch64::nat::{TCP_RST_IN, TCP_RST_OUT, TCP_SYNACK_IN};
    if proto == 6 {
        tcp & (TCP_RST_IN | TCP_RST_OUT) != 0 || (tcp & TCP_SYNACK_IN == 0 && bytes_in == 0)
    } else {
        bytes_in == 0
    }
}

/// The NAT table as issuer input: every live mapping (the AP's translated flows), times in ms from cntpct.
pub fn flows_from_nat(now: u64, freq: u64, out: &mut [FlowIn]) -> usize {
    let mut n = 0;
    arch_aarch64::nat::for_each_flow(now, &mut |v| {
        if let Some(slot) = out.get_mut(n) {
            *slot = FlowIn {
                src: u32::from_be_bytes(v.src),
                dst: u32::from_be_bytes(v.dst),
                dport: v.dport,
                bytes_out: v.bytes_out,
                first_ms: v.first.saturating_mul(1000) / freq.max(1),
                rst: rst_of(v.proto, v.bytes_in, v.tcp),
            };
            n += 1;
        }
    });
    n
}

/// A deviating device-hour (`neuro::Evidence`, its MAC resolved to the device's IPv4 by the caller).
#[derive(Clone, Copy, Debug)]
pub struct BehIn {
    pub src: u32,
    /// Hour of day, 0..=23.
    pub hour: u8,
    /// Index into `hal::neuroabi::DRIVERS` (volume, fan-out, novel-peers, dns, activity).
    pub driver: u8,
    /// 1/256; below 256 the contract makes no card.
    pub score_q8: u32,
}

/// How far back the window's DNS reaches (ms).
pub const DNS_WINDOW_MS: u64 = 3_600_000;

/// Why no job was issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The gate held it back (same rule and device within the hour, or the hourly cap).
    RateLimited,
    /// The window has no fact card: nothing for a model to explain.
    NoEvidence,
    /// The built context carries no detection (Neuro doc 74, rule R0; the Conductor's harness refuses such a job as
    /// `NoDetection` before any model): not issued. The issuer puts its detection into every window, so this is the
    /// same test the harness runs, kept here so a window that lost its detection never costs a placement.
    NoDetection,
    /// The window did not fit the workspace or the card contract refused it (never a truncated context).
    Window,
    /// The job did not fit `CMD_LOAD`'s input.
    Encode,
}

/// The flows one window may carry (per device, newest first).
pub const MAX_FLOWS: usize = 64;
/// The baseline pairs one window may carry (the device's habitual destinations among its flows).
pub const MAX_PAIRS: usize = 64;
/// The DNS queries and behaviour records one window may carry.
pub const MAX_DNS: usize = 64;
pub const MAX_BEHAV: usize = 8;
const ARENA: usize = 8192;
const CARDS: usize = 192;
const FANS: usize = 64;
const ALIASES: usize = 256;
/// `CMD_LOAD`'s input is env ‖ job; the job gets what env leaves.
pub const JOB_MAX: usize = hal::conductorabi::IN_MAX - hal::conductorabi::ENV2_LEN; // KR-11: `CMD_LOAD2`'s environment is the longer one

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
    pairs: [(&'static str, &'static str); MAX_PAIRS],
    dns: [cards::Dns<'static>; MAX_DNS],
    behav: [cards::Behaviour<'static>; MAX_BEHAV],
    cards: [Card; CARDS],
    fans: [Fan<'static>; FANS],
    aliases: [Alias<'static>; ALIASES],
    ctx: [u8; conductor_core::limits::MAX_CONTEXT],
    job: [u8; JOB_MAX],
}

// The workspace holds `&str` fields, so its empty value is not all-zero and a plain static would be stored in the
// image (53.8 KB of initialised data). It is zero-filled here and given its empty value in place at first use.
static mut WS: core::mem::MaybeUninit<Workspace> = core::mem::MaybeUninit::zeroed();
static mut WS_SET: bool = false;

/// The workspace, with its empty value written field by field at first use (no 54 KB temporary on the stack).
fn workspace() -> &'static mut Workspace {
    // SAFETY: core 0 only, one `issue` at a time. Every field is written before the first reference is formed
    // (the integer and byte arrays are valid as zeros).
    unsafe {
        let p = (*core::ptr::addr_of_mut!(WS)).as_mut_ptr();
        if !WS_SET {
            for i in 0..MAX_FLOWS {
                core::ptr::addr_of_mut!((*p).flows[i]).write(Flow::new(0, "", "", 0, 0, false));
            }
            for i in 0..MAX_PAIRS {
                core::ptr::addr_of_mut!((*p).pairs[i]).write(("", ""));
            }
            for i in 0..MAX_DNS {
                core::ptr::addr_of_mut!((*p).dns[i]).write(cards::Dns::new("", "", false));
            }
            for i in 0..MAX_BEHAV {
                core::ptr::addr_of_mut!((*p).behav[i]).write(cards::Behaviour { src: "", hour: 0, driver: "", score_q8: 0 });
            }
            for i in 0..CARDS {
                core::ptr::addr_of_mut!((*p).cards[i]).write(Card::EMPTY);
            }
            for i in 0..FANS {
                core::ptr::addr_of_mut!((*p).fans[i]).write(Fan::EMPTY);
            }
            for i in 0..ALIASES {
                core::ptr::addr_of_mut!((*p).aliases[i]).write(Alias::EMPTY);
            }
            WS_SET = true;
        }
        &mut *p
    }
}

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

/// How long an issued job may run: its deadline is `now + JOB_LIMIT_MS` (the harness's deadline is absolute on the
/// device's monotonic clock; a fixed number would expire every job once the device had been up that long).
pub const JOB_LIMIT_MS: u64 = 1_000_000;

/// The explainer call's compute budget: the Conductor's per-call ceiling (15 min, operator 2026-12-03, #1902). The
/// old 20 s per call / 60 s total refused every real explainer job: one is ~493 s on an A76 at 2.4 GHz
/// (`[P-model-real]`, 2026-12-02). One step, so the job total equals the one call.
pub const EXPLAIN_COMPUTE_MS: u32 = conductor_core::limits::MAX_COMPUTE_MS;
// the harness deadline must not cut a call the budget allows
const _: () = assert!(EXPLAIN_COMPUTE_MS as u64 <= JOB_LIMIT_MS);

/// Encode the explainer job for a window's context with the Conductor's own encoder (`conductor_core::job::ContextJob`,
/// the issuer's half of `JobSpec::decode_into`: one definition of the layout).
fn encode(out: &mut [u8], job_id: [u8; 16], model: &[u8; 32], ctx: &[u8], now_ms: u64) -> Option<usize> {
    job::ContextJob {
        job_id,
        model_digest: *model,
        tools_granted: 0, // the explainer turn
        l0: Verdict::Suspicious as u8, // a detection was raised
        budget: job::Budget { max_steps: 1, max_out_units_total: 4096, max_compute_ms_total: EXPLAIN_COMPUTE_MS, per_call_compute_ms: EXPLAIN_COMPUTE_MS, deadline_ms: now_ms.saturating_add(JOB_LIMIT_MS) },
        affinity_id: [0; 16],
        cache_scope: 0,
        offload_hints: 0,
        energy_policy: 0,
        slo_ttft_ms: 0,
        slo_tpot_ms: 0,
        intent: INTENT,
        context_class: CONTEXT_CLASS,
        context: ctx,
    }
    .encode(out)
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
pub fn issue(gate: &mut Gate, det: &DetIn, rule: &RuleText, flows: &[FlowIn], behaviour: &[BehIn], dns_since: u64, model: &[u8; 32], now_ms: u64) -> Result<(&'static [u8], u32), Skip> {
    if !gate.admit(det.rule_id, det.src, now_ms) {
        return Err(Skip::RateLimited);
    }
    // SAFETY: core 0 only, one call at a time (see `intern`).
    let ws = workspace();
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
        ws.flows[k] = Flow::new(t, src, dst, f.dport.into(), f.bytes_out.min((1 << 53) - 1), f.rst);
    }
    // Baseline pairs: the device's flow destinations that `pairbase` already knows as habitual.
    let mut np = 0;
    for &i in &picked[..n] {
        let f = flows[i];
        if np < MAX_PAIRS && crate::pairbase::is_baseline(det.src, f.dst, now_ms / 1000) {
            let dst = ip(ws, f.dst).ok_or(Skip::Window)?;
            if !ws.pairs[..np].iter().any(|p| p.1 == dst) {
                ws.pairs[np] = (src, dst);
                np += 1;
            }
        }
    }
    let mut idb = [0u8; 20];
    let id = intern(ws, &[dec(rule.id.into(), &mut idb)]).ok_or(Skip::Window)?;
    let ddst = if det.dst == 0 { "" } else { ip(ws, det.dst).ok_or(Skip::Window)? };
    let dets = [Detection { id, src, dst: ddst, port: det.dport.into(), category: rule.category, mitre: rule.mitre, severity: rule.severity.into(), rule_msg: rule.msg }];
    // DNS: the device's queries since `dns_since` (the caller's clock, the one Shield records with), newest first;
    // a name the card contract would refuse (not printable) is left out, never sent half-escaped.
    let mut nd = 0;
    let mut dns_err = false;
    {
        let ws2 = &mut *ws;
        crate::dnslog::for_client(det.src, dns_since, &mut |q, nx| {
            if nd >= MAX_DNS || dns_err || q.is_empty() || !q.iter().all(|c| (0x20..0x7f).contains(c)) {
                return;
            }
            match intern(ws2, &[q]) {
                Some(name) => {
                    ws2.dns[nd] = cards::Dns::new(src, name, nx);
                    nd += 1;
                }
                None => dns_err = true,
            }
        });
    }
    // Behaviour: the device's deviating hours, with Neuro's driver names.
    let mut nb = 0;
    for b in behaviour.iter().filter(|b| b.src == det.src).take(MAX_BEHAV) {
        let driver = hal::neuroabi::DRIVERS.get(usize::from(b.driver)).copied().unwrap_or("activity");
        ws.behav[nb] = cards::Behaviour { src, hour: u32::from(b.hour % 24), driver, score_q8: b.score_q8 };
        nb += 1;
    }
    let (flows_ws, pairs_ws, dns_ws, behav_ws, cards_ws, fans_ws, aliases_ws, ctx_ws) = (&mut ws.flows, &ws.pairs, &mut ws.dns, &ws.behav, &mut ws.cards, &mut ws.fans, &mut ws.aliases, &mut ws.ctx);
    let window = Window { flows: &mut flows_ws[..n], dns: &mut dns_ws[..nd], detections: &dets, behaviour: &behav_ws[..nb], baseline_pairs: &pairs_ws[..np], baseline_suffixes: &[] };
    let mut scratch = Scratch { cards: &mut cards_ws[..], fans: &mut fans_ws[..], aliases: &mut aliases_ws[..] };
    let mut out = Out::new(&mut ctx_ws[..]);
    let built = cards::build_window(window, cards::BUDGET, &mut scratch, &mut out).map_err(|_| Skip::Window)?;
    let ctx_len = out.n;
    if built.cards == 0 || ctx_len == 0 {
        return Err(Skip::NoEvidence);
    }
    if !neuro_contract::carries_detection(&ws.ctx[..ctx_len]) {
        return Err(Skip::NoDetection);
    }
    // job id: rule, device and time, so a retried job is recognisable and two different alerts never share one.
    let mut job_id = [0u8; 16];
    job_id[..2].copy_from_slice(&det.rule_id.to_le_bytes());
    job_id[2..6].copy_from_slice(&det.src.to_le_bytes());
    job_id[6..14].copy_from_slice(&det.ts_ms.to_le_bytes());
    let ctx = &ws.ctx[..ctx_len];
    let len = encode(&mut ws.job[..], job_id, model, ctx, now_ms).ok_or(Skip::Encode)?;
    let bytes = unsafe { core::slice::from_raw_parts(ws.job.as_ptr(), len) };
    Ok((bytes, built.cards))
}

/// A job built from a fixed detection and flows (the `[P-jobissue]` fixture's first job), for the harness host's
/// self-test (`[P-harness]`). Uses a private gate, and resets the pair baseline it touched.
pub fn sample_job() -> Option<&'static [u8]> {
    sample_job_for(&[0x66u8; 32])
}

/// Bench `apgoldjob`: the explainer job for a context already written (the golden window), encoded the way
/// [`issue`] encodes a built one. The bytes are valid until the next call.
#[cfg(feature = "apgoldjob")]
pub fn context_job_for(model: &[u8; 32], ctx: &[u8], now_ms: u64) -> Option<&'static [u8]> {
    let ws = workspace();
    let len = encode(&mut ws.job[..], *b"apgoldjob-window", model, ctx, now_ms)?;
    // SAFETY: as in `issue`: the workspace is static and the next call overwrites it.
    Some(unsafe { core::slice::from_raw_parts(ws.job.as_ptr(), len) })
}

/// [`sample_job`] for the model a node serves (`[P-join]`).
pub fn sample_job_for(model: &[u8; 32]) -> Option<&'static [u8]> {
    let dev = u32::from_be_bytes([192, 168, 50, 220]);
    let peer = u32::from_be_bytes([198, 51, 100, 17]);
    let mut flows = [FlowIn { src: 0, dst: 0, dport: 0, bytes_out: 0, first_ms: 0, rst: false }; 8];
    for (i, f) in flows.iter_mut().enumerate() {
        *f = FlowIn { src: dev, dst: peer, dport: 443, bytes_out: 1200 + i as u64, first_ms: 3_600_000 + 60_000 * i as u64, rst: false };
    }
    let det = DetIn { rule_id: 128, src: dev, dst: peer, dport: 443, ts_ms: 7_200_000 };
    let rule = RuleText { id: 1_200_128, msg: "Device behaviour change: a new destination pattern", category: "behaviour_change", mitre: "T1071", severity: 3 };
    crate::pairbase::reset();
    let r = issue(&mut Gate::new(), &det, &rule, &flows, &[], 0, model, 10_000).ok().map(|(b, _)| b);
    crate::pairbase::reset();
    r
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
    let mut flows = [FlowIn { src: 0, dst: 0, dport: 0, bytes_out: 0, first_ms: 0, rst: false }; 40]; // Neuro shows rst= above 50 % of > 20 flows
    for (i, f) in flows.iter_mut().enumerate() {
        let mine = i % 5 != 4;
        *f = FlowIn { src: if mine { dev } else { other }, dst: peer(if mine { 17 } else { 99 }), dport: if mine { 443 } else { 22 }, bytes_out: 1200 + i as u64, first_ms: 3_600_000 + 60_000 * i as u64, rst: i % 3 != 0 };
    }
    let det = DetIn { rule_id: 128, src: dev, dst: peer(17), dport: 443, ts_ms: 7_200_000 };
    let rule = RuleText { id: 1_200_128, msg: "Device behaviour change: a new destination pattern", category: "behaviour_change", mitre: "T1071", severity: 3 };
    let model = [0x66u8; 32];
    let mut gate = Gate::new();
    crate::pairbase::reset();
    let first = issue(&mut gate, &det, &rule, &flows, &[], 0, &model, 10_000);
    let (decoded, shape, named, absent, fits, cards) = match first {
        Ok((bytes, cards)) => {
            let spec = unsafe { &mut *core::ptr::addr_of_mut!(SPEC) };
            let dec = spec.decode_into(bytes).is_ok();
            let ctx = spec.context.as_slice();
            let has = |needle: &[u8]| ctx.windows(needle.len()).any(|w| w == needle);
            if !(has(b"det=behaviour_change[T1071,sev3,") && has(b"198.51.100.17") && has(b"rst=") && has(b" novel")) {
                kprint!(" jobissue: context was: {}\n", core::str::from_utf8(&ctx[..ctx.len().min(400)]).unwrap_or("?"));
            }
            (
                dec && spec.tools_granted == 0 && spec.n_evidence == 0 && spec.l0 == Verdict::Suspicious as u8
                    && spec.budget.deadline_ms == 10_000 + JOB_LIMIT_MS
                    && spec.budget.per_call_compute_ms == EXPLAIN_COMPUTE_MS && spec.budget.max_compute_ms_total == EXPLAIN_COMPUTE_MS,
                ctx.starts_with(b"F1 "),
                has(b"det=behaviour_change[T1071,sev3,") && has(b"198.51.100.17") && has(b"rst=") && has(b" novel"),
                !has(b"192.168.50.7") && !has(b"198.51.100.99"),
                bytes.len() <= JOB_MAX,
                cards,
            )
        }
        Err(_) => (false, false, false, false, false, 0),
    };
    let again = issue(&mut gate, &det, &rule, &flows, &[], 0, &model, 20_000);
    let other_dev = issue(&mut gate, &DetIn { src: other, dst: peer(99), dport: 22, ..det }, &rule, &flows, &[], 0, &model, 30_000);
    let gated = again.err() == Some(Skip::RateLimited) && other_dev.is_ok();
    // A habitual peer (learned before the horizon) is not novel: the same window, without " novel".
    crate::pairbase::observe(dev, peer(17), 1);
    let later = 1_000 * (1 + u64::from(crate::pairbase::HORIZON_S) + 60);
    let habitual = match issue(&mut Gate::new(), &det, &rule, &flows, &[], 0, &model, later) {
        Ok((bytes, _)) => {
            let spec = unsafe { &mut *core::ptr::addr_of_mut!(SPEC) };
            spec.decode_into(bytes).is_ok() && {
                let ctx = spec.context.as_slice();
                ctx.windows(9).any(|w| w == b"H1=192.16") && !ctx.windows(6).any(|w| w == b" novel")
            }
        }
        Err(_) => false,
    };
    crate::pairbase::reset();
    // Neuro's S0/REJ mapping on the NAT state: TCP with no SYN-ACK and nothing back, or a reset either way; UDP with
    // nothing back. A TCP flow that was answered and never reset is not `rst`.
    use arch_aarch64::nat::{TCP_RST_IN, TCP_RST_OUT, TCP_SYNACK_IN};
    let mapping = rst_of(6, 0, 0) && rst_of(6, 900, TCP_SYNACK_IN | TCP_RST_IN) && rst_of(6, 0, TCP_RST_OUT)
        && !rst_of(6, 900, TCP_SYNACK_IN) && rst_of(17, 0, 0) && !rst_of(17, 60, 0);
    // The adapter reads the live NAT table (nothing translated in this boot: no flows, no panic).
    let mut nat = [FlowIn { src: 0, dst: 0, dport: 0, bytes_out: 0, first_ms: 0, rst: false }; 4];
    let _ = flows_from_nat(0, 1, &mut nat);
    let pairs_ok = crate::pairbase::selftest() && habitual && mapping;
    // DNS + behaviour: 24 queries under one suffix, 20 of them NXDOMAIN (a DGA-like group), and one deviating hour.
    crate::dnslog::reset();
    let mut qn = *b"q00a7k.badsuffix.example";
    for i in 0..24u8 {
        qn[1] = b'0' + i / 10;
        qn[2] = b'0' + i % 10;
        crate::dnslog::note_query(dev, &qn, 1 + u64::from(i), false);
        if i < 20 {
            crate::dnslog::note_nx(dev, &qn, 2 + u64::from(i));
        }
    }
    crate::dnslog::note_query(other, b"not-this-device.example", 5, false);
    let beh = [BehIn { src: dev, hour: 3, driver: 2, score_q8: 400 }, BehIn { src: other, hour: 4, driver: 0, score_q8: 900 }];
    let dns_beh = match issue(&mut Gate::new(), &det, &rule, &flows, &beh, 0, &model, 50_000) {
        Ok((bytes, ncards)) => {
            let spec = unsafe { &mut *core::ptr::addr_of_mut!(SPEC) };
            spec.decode_into(bytes).is_ok() && {
                let ctx = spec.context.as_slice();
                let has = |needle: &[u8]| ctx.windows(needle.len()).any(|w| w == needle);
                let ok = has(b" dns ") && has(b"nxdomain=20/24") && has(b" behaviour hour=03 driver=novel-peers") && !has(b"not-this-device") && !has(b"hour=4");
                if !ok {
                    kprint!(" jobissue: dns/behaviour ({} cards, {} B) context was: {}\n", ncards, ctx.len(), core::str::from_utf8(&ctx[..ctx.len().min(600)]).unwrap_or("?"));
                }
                ok
            }
        }
        Err(e) => {
            kprint!(" jobissue: dns/behaviour job refused: {:?}\n", e);
            false
        }
    };
    crate::dnslog::reset();
    let pairs_ok = pairs_ok && dns_beh && crate::dnslog::selftest();
    let pass = decoded && shape && named && absent && fits && gated && pairs_ok;
    kprint!(
        " [P-jobissue] {} ADR 0071 D4 job issuer (observe-only, rate-limited): a behaviour-change detection + the device's flows -> the Conductor's card contract (cards::build_window, {} card(s)) -> a CMD_LOAD job the Conductor's JobSpec decoder accepts (explainer turn, no tools, context in place of cards)={} F-lines in order={} detection + peer named={} other device absent={} fits CMD_LOAD={} | same rule+device within the hour held back, another device let through={} | rst from the NAT TCP state (no reply / reset) shown, a habitual peer from the pair baseline not novel, the device's DNS group with its NXDOMAIN share and its deviating hour (another device's absent)={}\n",
        if pass { "PASS" } else { "FAIL" }, cards, decoded, shape, named, absent, fits, gated, pairs_ok
    );
    pass
}
