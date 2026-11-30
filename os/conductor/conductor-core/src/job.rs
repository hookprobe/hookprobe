// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The job the kernel hands the harness: intent, evidence cards with their data classes, granted tools,
//! the deterministic L0 verdict (if the core has one), the model, the budgets and the offload/cache wishes.
//!
//! The kernel is trusted, but the bytes still pass a strict decoder: evidence text is attacker-influenced
//! (it quotes what the network carried), so it is checked as inert text before it can reach a prompt.

use crate::buf::Buf;
use crate::cap::{cache_scope, energy, offload};
use crate::class::DataClass;
use crate::limits::*;
use crate::wire::{Reader, Writer};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Verdict {
    Benign = 1,
    Suspicious = 2,
    Malicious = 3,
    InsufficientEvidence = 4,
}

impl Verdict {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            1 => Self::Benign,
            2 => Self::Suspicious,
            3 => Self::Malicious,
            4 => Self::InsufficientEvidence,
            _ => return None,
        })
    }
    pub fn parse_name(s: &[u8]) -> Option<Self> {
        Some(match s {
            b"benign" => Self::Benign,
            b"suspicious" => Self::Suspicious,
            b"malicious" => Self::Malicious,
            b"insufficient_evidence" => Self::InsufficientEvidence,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Evidence {
    pub id: u16,
    pub class: DataClass,
    /// The answer must cite it (else INCOMPLETE), and placement must find a tier allowed to see it.
    pub required: bool,
    pub card: Buf<MAX_CARD>,
}

impl Evidence {
    pub const EMPTY: Self = Self { id: 0, class: DataClass::Public, required: false, card: Buf::new() };
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Budget {
    pub max_steps: u8,
    pub max_out_units_total: u32,
    pub max_compute_ms_total: u32,
    pub per_call_compute_ms: u32,
    /// Absolute, on the device's monotonic clock.
    pub deadline_ms: u64,
}

#[derive(Clone, Copy)]
pub struct JobSpec {
    pub job_id: [u8; 16],
    pub model_digest: [u8; 32],
    pub tools_granted: u8,
    /// Raw L0 verdict (0 = none); a plain byte so an empty job is all-zero (.bss, not .data).
    pub l0: u8,
    pub budget: Budget,
    pub affinity_id: [u8; 16],
    pub cache_scope: u8,
    pub offload_hints: u8,
    pub energy_policy: u8,
    pub slo_ttft_ms: u32,
    pub slo_tpot_ms: u32,
    pub intent: Buf<MAX_INTENT>,
    pub evidence: [Evidence; MAX_EVIDENCE],
    pub n_evidence: usize,
    /// A window's context as `neuro_contract::cards::build_window` wrote it (`F<n> …` lines, then `REST …`),
    /// in place of evidence cards. Empty when the job carries cards.
    pub context: Buf<MAX_CONTEXT>,
    /// The data class of the context (raw byte, so an empty job is all-zero). It holds addresses, so it is
    /// at least the class the owner gives those.
    pub context_class: u8,
}

impl JobSpec {
    pub const EMPTY: Self = Self {
        job_id: [0; 16],
        model_digest: [0; 32],
        tools_granted: 0,
        l0: 0,
        budget: Budget { max_steps: 0, max_out_units_total: 0, max_compute_ms_total: 0, per_call_compute_ms: 0, deadline_ms: 0 },
        affinity_id: [0; 16],
        cache_scope: 0,
        offload_hints: 0,
        energy_policy: 0,
        slo_ttft_ms: 0,
        slo_tpot_ms: 0,
        intent: Buf::new(),
        evidence: [Evidence::EMPTY; MAX_EVIDENCE],
        n_evidence: 0,
        context: Buf::new(),
        context_class: 0,
    };

    /// An investigation turn (Neuro's request with its five tools) instead of an explainer turn.
    pub fn is_investigation(&self) -> bool {
        self.tools_granted & crate::tools::bit::INV_ALL != 0
    }

    /// The job's evidence is a window's context, not cards.
    pub fn has_context(&self) -> bool {
        !self.context.is_empty()
    }

    /// The context without its closing `REST` line, and that line (empty if there is none).
    pub fn context_parts(&self) -> (&[u8], &[u8]) {
        let c = self.context.as_slice();
        let start = c.iter().rposition(|b| *b == b'\n').map_or(0, |i| i.saturating_add(1));
        match c.get(start..) {
            Some(last) if last.starts_with(b"REST ") => (c.get(..start.saturating_sub(1)).unwrap_or(&[]), last),
            _ => (c, &[]),
        }
    }

    pub fn l0_verdict(&self) -> Option<Verdict> {
        Verdict::from_u8(self.l0)
    }

    pub fn evidence(&self) -> &[Evidence] {
        self.evidence.get(..self.n_evidence).unwrap_or(&[])
    }

    pub fn index_of(&self, id: u16) -> Option<usize> {
        self.evidence().iter().position(|e| e.id == id)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobError {
    Length,
    Text,
    Class,
    DuplicateId,
    Budget,
    Option,
}

/// A context is fact lines `F<digits> <text>`, numbered from 1 in order, optionally closed by one `REST <text>`
/// line. No other line kind, no empty line: nothing in it can pose as a result, a question or a second context.
fn context_shape(ctx: &[u8]) -> bool {
    let mut expect = 1u32;
    let mut closed = false;
    for line in ctx.split(|b| *b == b'\n') {
        if closed {
            return false;
        }
        if line.starts_with(b"REST ") {
            closed = true;
            continue;
        }
        let Some(rest) = line.strip_prefix(b"F") else { return false };
        let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        let num = rest.get(..digits).and_then(|d| core::str::from_utf8(d).ok()).and_then(|d| d.parse::<u32>().ok());
        if num != Some(expect) || rest.get(digits) != Some(&b' ') || rest.len() <= digits.saturating_add(1) || rest.first() == Some(&b'0') {
            return false;
        }
        expect = expect.saturating_add(1);
    }
    true
}

/// Inert text: valid UTF-8; no control characters except newline; no DEL; no bidirectional overrides or
/// isolates (they let text render differently from what it is). Shared by job cards, tool results and the
/// model's summary.
pub fn inert_text(b: &[u8]) -> bool {
    let Ok(s) = core::str::from_utf8(b) else { return false };
    s.chars().all(|c| {
        let cp = c as u32;
        !(cp < 0x20 && c != '\n'
            || cp == 0x7f
            || (0x80..0xa0).contains(&cp)
            || (0x202a..=0x202e).contains(&cp)
            || (0x2066..=0x2069).contains(&cp)
            || cp == 0x200e
            || cp == 0x200f)
    })
}

impl JobSpec {
    /// Decode in place (the struct is ~9 KiB; the EL0 harness keeps it in .bss, never on the stack).
    ///
    /// Layout: job_id[16] model[32] tools u8 l0 u8 steps u8 cache_scope u8 offload u8 energy u8
    /// affinity[16] slo_ttft u32 slo_tpot u32 out_total u32 compute_total u32 per_call u32 deadline u64
    /// intent_len u16 intent n_ev u8 { id u16 class u8 required u8 len u16 text }* ctx_class u8 ctx_len u16 ctx
    /// A job carries cards or a context (`ctx_len` > 0), never both. A context is a list of `F<n> …` lines,
    /// optionally closed by one `REST …` line; Conductor's own tools need cards and cannot be granted with it.
    /// Reset in place (no 9 KiB temporary).
    pub fn reset(&mut self) {
        self.job_id = [0; 16];
        self.model_digest = [0; 32];
        self.tools_granted = 0;
        self.l0 = 0;
        self.budget = Budget::default();
        self.affinity_id = [0; 16];
        self.cache_scope = 0;
        self.offload_hints = 0;
        self.energy_policy = 0;
        self.slo_ttft_ms = 0;
        self.slo_tpot_ms = 0;
        self.intent.clear();
        for e in self.evidence.iter_mut() {
            e.id = 0;
            e.class = DataClass::Public;
            e.required = false;
            e.card.clear();
        }
        self.n_evidence = 0;
        self.context.clear();
        self.context_class = 0;
    }

    pub fn decode_into(&mut self, b: &[u8]) -> Result<(), JobError> {
        self.reset();
        let r = &mut Reader::new(b);
        let e = JobError::Length;
        self.job_id = r.arr().ok_or(e)?;
        self.model_digest = r.arr().ok_or(e)?;
        self.tools_granted = r.u8().ok_or(e)?;
        // The two tool sets belong to different turns and are never offered together.
        let t = self.tools_granted;
        if t & !crate::tools::bit::VALID != 0 || (t & crate::tools::bit::ALL != 0 && t & crate::tools::bit::INV_ALL != 0) {
            return Err(JobError::Option);
        }
        self.l0 = r.u8().ok_or(e)?;
        if self.l0 != 0 && Verdict::from_u8(self.l0).is_none() {
            return Err(JobError::Option);
        }
        let steps = r.u8().ok_or(e)?;
        self.cache_scope = r.u8().ok_or(e)?;
        self.offload_hints = r.u8().ok_or(e)?;
        self.energy_policy = r.u8().ok_or(e)?;
        if self.cache_scope > cache_scope::MAX || self.offload_hints & !offload::ALL != 0 || self.energy_policy & !energy::ALL != 0 {
            return Err(JobError::Option);
        }
        self.affinity_id = r.arr().ok_or(e)?;
        if self.cache_scope == cache_scope::SESSION && self.affinity_id == [0; 16] {
            return Err(JobError::Option);
        }
        self.slo_ttft_ms = r.u32().ok_or(e)?;
        self.slo_tpot_ms = r.u32().ok_or(e)?;
        self.budget = Budget {
            max_steps: steps,
            max_out_units_total: r.u32().ok_or(e)?,
            max_compute_ms_total: r.u32().ok_or(e)?,
            per_call_compute_ms: r.u32().ok_or(e)?,
            deadline_ms: r.u64().ok_or(e)?,
        };
        let bd = &self.budget;
        if !(1..=MAX_STEPS).contains(&bd.max_steps)
            || bd.max_out_units_total == 0
            || bd.max_compute_ms_total == 0
            || !(1..=MAX_COMPUTE_MS).contains(&bd.per_call_compute_ms)
        {
            return Err(JobError::Budget);
        }
        let n = usize::from(r.u16().ok_or(e)?);
        let intent = r.take(n).ok_or(e)?;
        if intent.is_empty() || !inert_text(intent) {
            return Err(JobError::Text);
        }
        self.intent.set(intent).ok_or(JobError::Length)?;
        let n_ev = usize::from(r.u8().ok_or(e)?);
        if n_ev > MAX_EVIDENCE {
            return Err(JobError::Length);
        }
        for i in 0..n_ev {
            let id = r.u16().ok_or(e)?;
            let class = DataClass::from_u8(r.u8().ok_or(e)?).ok_or(JobError::Class)?;
            let required = match r.u8().ok_or(e)? {
                0 => false,
                1 => true,
                _ => return Err(JobError::Option),
            };
            let len = usize::from(r.u16().ok_or(e)?);
            let text = r.take(len).ok_or(e)?;
            if text.is_empty() || !inert_text(text) {
                return Err(JobError::Text);
            }
            if self.evidence().iter().any(|x| x.id == id) {
                return Err(JobError::DuplicateId);
            }
            let slot = self.evidence.get_mut(i).ok_or(e)?;
            slot.id = id;
            slot.class = class;
            slot.required = required;
            slot.card.set(text).ok_or(JobError::Length)?;
            self.n_evidence = i.checked_add(1).ok_or(e)?;
        }
        let class = r.u8().ok_or(e)?;
        let n = usize::from(r.u16().ok_or(e)?);
        let ctx = r.take(n).ok_or(e)?;
        if !ctx.is_empty() {
            DataClass::from_u8(class).ok_or(JobError::Class)?;
            if self.n_evidence != 0 || self.tools_granted & crate::tools::bit::ALL != 0 {
                return Err(JobError::Option);
            }
            if !inert_text(ctx) || !context_shape(ctx) {
                return Err(JobError::Text);
            }
            self.context.set(ctx).ok_or(JobError::Length)?;
            self.context_class = class;
        } else if class != 0 {
            return Err(JobError::Option);
        }
        if !r.done() {
            return Err(JobError::Length);
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ the issuer's side (the kernel)

/// A job whose evidence is a window's context, as its issuer holds it: borrowed text, no 9 KiB `JobSpec`.
/// [`ContextJob::encode`] writes the bytes [`JobSpec::decode_into`] reads, so the layout has one definition.
#[derive(Clone, Copy, Debug)]
pub struct ContextJob<'a> {
    pub job_id: [u8; 16],
    pub model_digest: [u8; 32],
    /// 0 for an explainer turn; investigation bits (`tools::bit::INV_ALL`) for an investigation turn.
    pub tools_granted: u8,
    /// Raw L0 verdict (0 = none).
    pub l0: u8,
    /// `deadline_ms` is absolute on the device's monotonic clock: the issuer adds its time limit to now.
    pub budget: Budget,
    pub affinity_id: [u8; 16],
    pub cache_scope: u8,
    pub offload_hints: u8,
    pub energy_policy: u8,
    pub slo_ttft_ms: u32,
    pub slo_tpot_ms: u32,
    pub intent: &'a [u8],
    /// `DataClass` as a byte.
    pub context_class: u8,
    /// `neuro_contract::cards::build_window`'s output.
    pub context: &'a [u8],
}

/// The fixed part every job starts with, up to and including the intent.
fn put_head(w: &mut Writer, ids: (&[u8; 16], &[u8; 32]), opts: [u8; 6], affinity: &[u8; 16], slo: [u32; 2], b: &Budget, intent: &[u8]) -> Option<()> {
    w.put(ids.0)?;
    w.put(ids.1)?;
    w.put(&opts)?;
    w.put(affinity)?;
    for v in [slo[0], slo[1], b.max_out_units_total, b.max_compute_ms_total, b.per_call_compute_ms] {
        w.u32(v)?;
    }
    w.u64(b.deadline_ms)?;
    w.u16(u16::try_from(intent.len()).ok()?)?;
    w.put(intent)
}

impl ContextJob<'_> {
    /// Write the job. Returns its length, or `None` if `out` is too small or a text is longer than its field.
    /// It does not judge the job: `JobSpec::decode_into` does, on the harness's side.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if self.intent.len() > MAX_INTENT || self.context.len() > MAX_CONTEXT {
            return None;
        }
        let mut w = Writer::new(out);
        let opts = [self.tools_granted, self.l0, self.budget.max_steps, self.cache_scope, self.offload_hints, self.energy_policy];
        put_head(&mut w, (&self.job_id, &self.model_digest), opts, &self.affinity_id, [self.slo_ttft_ms, self.slo_tpot_ms], &self.budget, self.intent)?;
        w.u8(0)?; // no evidence cards
        w.u8(self.context_class)?;
        w.u16(u16::try_from(self.context.len()).ok()?)?;
        w.put(self.context)?;
        Some(w.len())
    }
}

impl JobSpec {
    /// Write a decoded job back: the inverse of [`JobSpec::decode_into`], byte for byte.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut w = Writer::new(out);
        let opts = [self.tools_granted, self.l0, self.budget.max_steps, self.cache_scope, self.offload_hints, self.energy_policy];
        put_head(&mut w, (&self.job_id, &self.model_digest), opts, &self.affinity_id, [self.slo_ttft_ms, self.slo_tpot_ms], &self.budget, self.intent.as_slice())?;
        w.u8(u8::try_from(self.n_evidence).ok()?)?;
        for e in self.evidence() {
            w.u16(e.id)?;
            w.u8(e.class as u8)?;
            w.u8(u8::from(e.required))?;
            w.u16(u16::try_from(e.card.len()).ok()?)?;
            w.put(e.card.as_slice())?;
        }
        w.u8(self.context_class)?;
        w.u16(u16::try_from(self.context.len()).ok()?)?;
        w.put(self.context.as_slice())?;
        Some(w.len())
    }
}
