// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What an owner is shown when a job has finished (ADR 0071 C4): one JSON object in the shape Mission Control's
//! planner contract already reads (`os/mission-control/src/store/plannerApi.ts`, `PlannerResponse`):
//! `answer`, `explanation { why, confidence, model }`, `change`, `warnings`. `change` is always `null`: an
//! explanation changes nothing.
//!
//! The host calls [`render`] with what the harness told it and nothing else: the `Finished` action, the
//! shown-answer payload if there was one ([`crate::abi::decode_shown`]), an investigation's steps if there were
//! any ([`crate::abi::decode_steps`]) and the model's signed header digest.
//! Every sentence that is not the model's summary is fixed text from this file, so the page can say which
//! words are a model's and which are the device's. No outcome is rendered as an answer it did not produce: a
//! refusal says it is a refusal, a rule's answer says it is a rule's.
//!
//! `verdict` is the one the verifier lets the page show: the device's rule's, where it has one. A model's own
//! reading is `model_verdict`, and `decided_by` is `rule` or `nobody`, never the model.
//!
//! Extra fields (`outcome`, `verdict`, `model_verdict`, `decided_by`, `status`, `severity`, `next_step`, `evidence`,
//! `entities`) carry the same facts as typed values for a page that wants them. `steps` is what an investigation
//! did, one entry per model call (`abi::decode_steps`).

use crate::abi::HostShown;
use crate::wire::Writer;

/// Version byte of the shown-answer payload (`abi::decode_shown`). It lives here and not in `abi` because the
/// kernel mirrors every top-level constant of `abi` (`hal::conductorabi`), and this one is not part of the
/// IO page's layout: the host reads the payload only through `decode_shown`.
pub const SHOWN_V1: u8 = 1;
/// Longest alias the host accepts in a shown answer (`H1`, `R12`, `D3`: a letter and digits).
pub const SHOWN_ALIAS_MAX: usize = 8;
/// Version byte of the steps payload after an investigation's end (`abi::decode_steps`).
pub const STEPS_V1: u8 = 2;
/// Most bytes of steps text: `MAX_STEPS` lines of at most 128 bytes.
pub const STEPS_MAX: usize = crate::limits::MAX_STEPS as usize * 128;

/// `Finished` as the host decoded it (`abi::HostAction::Finished`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fin {
    pub kind: u8,
    pub code: u16,
    pub status: u8,
    pub shown: u8,
    pub l0: u8,
    pub model: u8,
}

/// `explanation.model` when no model produced what is shown.
pub const MODEL_NONE: &str = "none (answered by the device)";
/// Prefix of `explanation.model` when a model answered; 16 hex digits of its signed header digest follow.
pub const MODEL_PREFIX: &str = "heqk-engine::";

const KINDS: [&str; 6] = ["", "verified", "rejected", "refused", "aborted", "investigated"];
const VERDICTS: [&str; 5] = ["", "benign", "suspicious", "malicious", "insufficient_evidence"];
const STATUSES: [&str; 6] = ["", "rejected", "conflict", "incomplete", "unverified", "valid"];

/// One sentence per verifier finding (`verify::Finding`), shown as a warning.
const FINDINGS: [&str; 10] = [
    "",
    "The answer cites evidence that does not exist or was not shown to the model.",
    "The answer cites the same evidence twice.",
    "The answer has no summary.",
    "The model's verdict differs from the device's rule; the rule's verdict is shown.",
    "The answer does not cite the evidence the job requires.",
    "The model states a verdict the device's rule cannot reproduce.",
    "The summary names an attack technique that does not exist.",
    "The summary names a CVE that no lookup returned.",
    "The summary names a service whose port is not in the evidence.",
];

/// `harness::Violation`.
const VIOLATIONS: [&str; 11] = [
    "",
    "a malformed frame",
    "a frame for another capability",
    "frames out of order",
    "an oversized answer",
    "an answer that does not match its hash",
    "a bad signature on the result",
    "a usage report over the budget",
    "data after the final frame",
    "an answer outside the agreed form",
    "too many refused tool calls",
];

/// `place::PlaceRefusal`.
const REFUSALS: [&str; 8] = [
    "",
    "Running models off this device is turned off.",
    "No enabled worker may see the kind of data this alert holds.",
    "No paired worker is available.",
    "The only suitable worker is busy.",
    "No worker can answer within the time allowed.",
    "There is no evidence a model may be shown for this alert, so no model was asked.",
    "Nothing was detected in this window, so no model was asked. Verdict: insufficient evidence. Next step: observe.",
];

/// `harness::Abort`.
const ABORTS: [&str; 12] = [
    "",
    "the job used up its budget",
    "the job reached its deadline",
    "the worker stopped answering",
    "the worker reported an error",
    "the device refused to sign the request",
    "the signed request did not match what was asked",
    "the session with the worker failed",
    "it was cancelled",
    "the prompt was too large",
    "a lookup failed",
    "the harness and the device disagreed about the protocol",
];

/// `harness::Investigation`.
const INVESTIGATIONS: [&str; 7] = [
    "",
    "The model looked at the alert again and asked for no further check.",
    "The device ran the check the model asked for.",
    "The model proposed a policy change. It is waiting for you; nothing was changed.",
    "The model asked for a check this job does not allow; it was not run.",
    "A check cleared the alert, so the investigation stopped. The earlier verdict stands.",
    "A check found a harmless explanation, but it does not account for everything the alert shows. The earlier verdict stands.",
];

fn pick(table: &'static [&'static str], i: usize) -> &'static str {
    table.get(i).copied().filter(|s| !s.is_empty()).unwrap_or("an unknown reason")
}

struct J<'a, 'b>(&'a mut Writer<'b>);

impl J<'_, '_> {
    fn raw(&mut self, s: &str) -> Option<()> {
        self.0.put(s.as_bytes())
    }
    /// Text inside a JSON string: quotes, backslashes and control characters escaped; the rest as it is
    /// (the input is UTF-8 already checked by the caller).
    fn text(&mut self, s: &[u8]) -> Option<()> {
        const H: &[u8; 16] = b"0123456789abcdef";
        for &b in s {
            match b {
                b'"' => self.0.put(b"\\\"")?,
                b'\\' => self.0.put(b"\\\\")?,
                b'\n' => self.0.put(b"\\n")?,
                0..=0x1f | 0x7f => self.0.put(&[b'\\', b'u', b'0', b'0', *H.get(usize::from(b >> 4))?, *H.get(usize::from(b & 15))?])?,
                // `<` and `>` cannot start markup in a page that inserts the text as HTML by mistake.
                b'<' => self.0.put(b"\\u003c")?,
                b'>' => self.0.put(b"\\u003e")?,
                _ => self.0.u8(b)?,
            }
        }
        Some(())
    }
    fn str(&mut self, s: &str) -> Option<()> {
        self.raw("\"")?;
        self.text(s.as_bytes())?;
        self.raw("\"")
    }
    fn dec(&mut self, mut v: u32) -> Option<()> {
        let mut d = [0u8; 10];
        let mut n = d.len();
        loop {
            n = n.checked_sub(1)?;
            *d.get_mut(n)? = b'0'.checked_add(u8::try_from(v % 10).ok()?)?;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.0.put(d.get(n..)?)
    }
    fn key(&mut self, k: &str) -> Option<()> {
        self.str(k)?;
        self.raw(":")
    }
}

/// Whether the model's summary may be shown: the job ended verified, the status is not `rejected`, and the
/// shown-answer payload decoded.
pub fn shows_model_text(fin: &Fin, shown: Option<&HostShown>) -> bool {
    fin.kind == 1 && fin.status != 1 && shown.is_some()
}

/// Write the JSON object; returns its length, or `None` if `out` is too small (nothing shown, never a cut
/// object). `model` is the signed header digest of the model the job named (`Loader::model_digest`).
pub fn render(fin: &Fin, shown: Option<&HostShown>, steps: Option<&[u8]>, model: &[u8; 32], out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    let mut j = J(&mut w);
    let model_text = shows_model_text(fin, shown);
    let l0 = fin.l0 != 0;
    let verdict = pick(&VERDICTS, usize::from(fin.shown));

    j.raw("{")?;
    j.key("answer")?;
    j.raw("\"")?;
    match (fin.kind, shown) {
        (1, Some(s)) if model_text => j.text(s.summary)?,
        (1, _) if fin.status == 1 => j.text(b"The model's answer did not pass the device's checks and is not shown.")?,
        (1, _) => j.text(b"The model's answer could not be read and is not shown.")?,
        (2, _) => {
            j.text(b"The worker broke the protocol (")?;
            j.text(pick(&VIOLATIONS, usize::from(fin.code)).as_bytes())?;
            j.text(b"). Its answer was discarded.")?;
        }
        (3, _) => j.text(pick(&REFUSALS, usize::from(fin.code)).as_bytes())?,
        (4, _) => {
            j.text(b"The job did not finish: ")?;
            j.text(pick(&ABORTS, usize::from(fin.code)).as_bytes())?;
            j.text(b".")?;
        }
        (5, _) => j.text(pick(&INVESTIGATIONS, usize::from(fin.code)).as_bytes())?,
        _ => j.text(b"The job ended in a way this device does not know.")?,
    }
    j.raw("\",")?;

    j.key("explanation")?;
    j.raw("{")?;
    j.key("why")?;
    j.raw("\"")?;
    match (fin.kind, shown) {
        (1, sh) => {
            if fin.shown != 0 {
                j.text(b"Verdict: ")?;
                j.text(verdict.as_bytes())?;
                if l0 {
                    j.text(b" (decided by the device's rule")?;
                    if fin.model != 0 && fin.model != fin.shown {
                        j.text(b"; the model said ")?;
                        j.text(pick(&VERDICTS, usize::from(fin.model)).as_bytes())?;
                    }
                    j.text(b")")?;
                }
                j.text(b".")?;
            } else if fin.model != 0 {
                // The verifier shows a verdict only where a rule of the device has one.
                j.text(b"The model's reading: ")?;
                j.text(pick(&VERDICTS, usize::from(fin.model)).as_bytes())?;
                j.text(b". No rule of the device confirms it.")?;
            } else {
                j.text(b"No verdict.")?;
            }
            if let (true, Some(s)) = (model_text, sh) {
                j.text(b" Severity: ")?;
                j.text(pick(&neuro_contract::SEVERITIES, usize::from(s.severity)).as_bytes())?;
                j.text(b". Next step: ")?;
                j.text(pick(&neuro_contract::NEXT_STEPS, usize::from(s.next_step)).as_bytes())?;
                j.text(b".")?;
                if !s.cites().is_empty() {
                    j.text(b" Evidence:")?;
                    for (i, &c) in s.cites().iter().enumerate() {
                        j.text(if i == 0 { b" F" } else { b", F" })?;
                        j.dec(u32::from(c))?;
                    }
                    j.text(b".")?;
                }
                if !s.entities().is_empty() {
                    j.text(b" Concerns:")?;
                    for (i, e) in s.entities().iter().enumerate() {
                        j.text(if i == 0 { b" " } else { b", " })?;
                        j.text(e)?;
                    }
                    j.text(b".")?;
                }
            }
        }
        (3, _) if fin.code == 7 => j.text(b"A rule of the device answered, not a model: an explanation needs a detection to explain.")?,
        (3, _) => j.text(b"The device decided this before any model was asked.")?,
        (5, _) => j.text(b"This says what happened to the model's request, not that the request was a good one.")?,
        _ => j.text(b"No answer was accepted, so there is nothing to explain.")?,
    }
    j.raw("\",")?;
    j.key("confidence")?;
    j.dec(match shown {
        Some(s) if model_text => u32::from(s.confidence),
        _ => 0,
    })?;
    j.raw(",")?;
    j.key("model")?;
    j.raw("\"")?;
    if matches!(fin.kind, 1 | 5) {
        const H: &[u8; 16] = b"0123456789abcdef";
        j.raw(MODEL_PREFIX)?;
        for &b in model.get(..8)? {
            j.0.put(&[*H.get(usize::from(b >> 4))?, *H.get(usize::from(b & 15))?])?;
        }
    } else {
        j.raw(MODEL_NONE)?;
    }
    j.raw("\"},")?;

    j.key("change")?;
    j.raw("null,")?;

    j.key("warnings")?;
    j.raw("[")?;
    let mut first = true;
    let mut warn = |j: &mut J, s: &str| -> Option<()> {
        if !core::mem::take(&mut first) {
            j.raw(",")?;
        }
        j.str(s)
    };
    if fin.kind == 1 {
        if fin.code != 0 {
            warn(&mut j, pick(&FINDINGS, usize::from(fin.code)))?;
        }
        match fin.status {
            1 | 5 => {}
            2 => warn(&mut j, "The model and the device's rule disagree.")?,
            3 => warn(&mut j, "The answer is incomplete.")?,
            4 => warn(&mut j, "The answer could not be fully checked against the evidence.")?,
            _ => warn(&mut j, "The answer's status is unknown.")?,
        }
        if fin.status != 1 && shown.is_none() {
            warn(&mut j, "The answer's text was not delivered in a readable form.")?;
        }
    }
    j.raw("],")?;

    j.key("outcome")?;
    j.str(pick(&KINDS, usize::from(fin.kind)))?;
    j.raw(",")?;
    j.key("verdict")?;
    match (fin.kind, fin.code) {
        (1, _) if fin.shown != 0 => j.str(verdict)?,
        (3, 7) => j.str(neuro_contract::NO_DETECTION.0)?,
        _ => j.raw("null")?,
    }
    j.raw(",")?;
    j.key("model_verdict")?;
    if fin.kind == 1 && fin.model != 0 {
        j.str(pick(&VERDICTS, usize::from(fin.model)))?;
    } else {
        j.raw("null")?;
    }
    j.raw(",")?;
    j.key("decided_by")?;
    j.str(match (fin.kind, fin.code) {
        (1, _) if l0 => "rule",
        (1, _) => "nobody",
        (3, _) => "rule",
        _ => "nobody",
    })?;
    j.raw(",")?;
    j.key("status")?;
    if fin.kind == 1 {
        j.str(pick(&STATUSES, usize::from(fin.status)))?;
    } else {
        j.raw("null")?;
    }
    j.raw(",")?;
    j.key("severity")?;
    match shown {
        Some(s) if model_text => j.str(pick(&neuro_contract::SEVERITIES, usize::from(s.severity)))?,
        _ => j.raw("null")?,
    }
    j.raw(",")?;
    j.key("next_step")?;
    match (shown, fin.kind, fin.code) {
        (Some(s), _, _) if model_text => j.str(pick(&neuro_contract::NEXT_STEPS, usize::from(s.next_step)))?,
        (_, 3, 7) => j.str(neuro_contract::NO_DETECTION.1)?,
        _ => j.raw("null")?,
    }
    j.raw(",")?;
    j.key("evidence")?;
    j.raw("[")?;
    if let (true, Some(s)) = (model_text, shown) {
        for (i, &c) in s.cites().iter().enumerate() {
            j.raw(if i == 0 { "\"F" } else { ",\"F" })?;
            j.dec(u32::from(c))?;
            j.raw("\"")?;
        }
    }
    j.raw("],")?;
    j.key("entities")?;
    j.raw("[")?;
    if let (true, Some(s)) = (model_text, shown) {
        for (i, e) in s.entities().iter().enumerate() {
            j.raw(if i == 0 { "\"" } else { ",\"" })?;
            j.text(e)?;
            j.raw("\"")?;
        }
    }
    j.raw("],")?;
    // What an investigation did, one entry per model call, in the harness's fixed words: tools and aliases
    // only. Empty for every other ending.
    j.key("steps")?;
    j.raw("[")?;
    if let (4 | 5, Some(text)) = (fin.kind, steps) {
        for (i, line) in text.split(|&c| c == b'\n').filter(|l| !l.is_empty()).enumerate() {
            j.raw(if i == 0 { "\"" } else { ",\"" })?;
            j.text(line)?;
            j.raw("\"")?;
        }
    }
    j.raw("]}")?;
    Some(w.len())
}

/// The largest object [`render`] writes: every summary byte escaped to six, plus the fixed parts.
pub const RENDER_MAX: usize = crate::limits::MAX_SUMMARY * 6 + 1536 + STEPS_MAX * 6;
