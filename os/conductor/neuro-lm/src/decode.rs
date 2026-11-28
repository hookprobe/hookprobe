// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Evidence-closed greedy decoding for the explainer, with two exact speed-ups.
//!
//! **Constraint.** Every candidate token is checked against the answer automaton of `neuro_contract` (the
//! same one the verifier parses with). Greedy decoding picks the highest logit among allowed tokens; end of
//! generation is allowed only when the answer is complete; added tokens never appear inside an answer. This
//! is what llama-server does with Neuro's `json_schema` response format at temperature 0.
//!
//! **Head pruning** (exact). Outside free-text strings the grammar allows few tokens. The decoder lists them
//! first and computes only those rows of the output head (18 % of Qwen3-1.7B's bytes per token). The rows it
//! computes are bit-identical to a full head, so the choice is identical.
//!
//! **Verified speculation** (exact). Drafts come from text the grammar forces (key names, the rest of an
//! enum or id) and from n-gram lookup in the prompt and the answer so far (copied fact ids, names, numbers).
//! One batched forward pass checks them: each column is bit-identical to a one-token pass, and a draft token
//! is kept only if it is the masked greedy choice. The output is therefore exactly the sequential output;
//! only the number of passes over the weights goes down.

use crate::qwen3::{Head, Kv, Model, Work, MAX_BATCH};
use crate::tok::Tokenizer;
use crate::LmError;
use neuro_contract::inv::ToolMachine;
use neuro_contract::Machine;
use neuro_kernels::Simd;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Use a pruned head when at most this many tokens are allowed (0 disables pruning).
    pub prune_max: usize,
    /// Draft tokens per verification pass (0 disables speculation; at most `batch − 1` of the `Work`).
    pub draft_max: usize,
    /// Most tokens to generate.
    pub max_new: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Forward passes after the prompt (each reads the weights once).
    pub passes: u32,
    /// Tokens generated (end of generation included).
    pub tokens: u32,
    /// Passes that computed a pruned head, and the head rows they computed in total.
    pub pruned_passes: u32,
    pub pruned_rows: u64,
    /// Draft tokens proposed, and accepted by verification.
    pub drafted: u32,
    pub accepted: u32,
    /// Prompt passes (batched).
    pub prefill_passes: u32,
}

/// Is `id` allowed next?
fn allowed(m: &Machine, tok: &Tokenizer, eog: &[u32], id: u32) -> bool {
    if eog.contains(&id) {
        return m.accepting();
    }
    if tok.is_added(id) {
        return false;
    }
    match tok.bytes(id as usize) {
        Some(b) => m.accepts(b),
        None => false,
    }
}

/// Masked greedy choice: the highest logit among allowed tokens, lowest id on ties.
/// The constrained greedy choice: the highest logit among the tokens the answer automaton allows (an end-of-
/// generation id only where the answer may end). Public for the fidelity check, which replays it per step.
pub fn pick(logits: &[i64], m: &Machine, tok: &Tokenizer, eog: &[u32]) -> Option<u32> {
    // Fast path: the unconstrained argmax is usually allowed.
    let mut best: Option<(usize, i64)> = None;
    for (i, &v) in logits.iter().enumerate() {
        if best.is_none_or(|(_, b)| v > b) {
            best = Some((i, v));
        }
    }
    let (i, _) = best?;
    if allowed(m, tok, eog, i as u32) {
        return Some(i as u32);
    }
    let mut best: Option<(u32, i64)> = None;
    for (i, &v) in logits.iter().enumerate() {
        if best.is_none_or(|(_, b)| v > b) && allowed(m, tok, eog, i as u32) {
            best = Some((i as u32, v));
        }
    }
    best.map(|b| b.0)
}

/// Every allowed token id, ascending, into `list` (returns the count; stops at the list's capacity, which
/// the caller treats as "too many to prune").
fn list_allowed(m: &Machine, tok: &Tokenizer, eog: &[u32], vocab: usize, list: &mut [u32]) -> usize {
    let mut n = 0usize;
    for id in 0..vocab as u32 {
        if allowed(m, tok, eog, id) {
            match list.get_mut(n) {
                Some(s) => *s = id,
                None => return n + 1,
            }
            n += 1;
        }
    }
    n
}

/// Bytes the grammar forces from `m` (one allowed byte at each step), at most `out.len()`.
fn forced_bytes(m: &Machine, out: &mut [u8]) -> usize {
    let mut m = *m;
    let mut n = 0usize;
    while n < out.len() {
        let mut only: Option<u8> = None;
        let mut count = 0u32;
        for b in 0..=255u8 {
            if m.accepts(&[b]) {
                count += 1;
                only = Some(b);
                if count > 1 {
                    break;
                }
            }
        }
        match (count, only) {
            (1, Some(b)) => {
                if let Some(s) = out.get_mut(n) {
                    *s = b;
                }
                m.feed(&[b]);
                n += 1;
            }
            _ => break,
        }
    }
    n
}

/// Draft up to `max` tokens: grammar-forced text first, else the tokens that followed the most recent
/// earlier occurrence of the last 3 (or 2) tokens in `history`. Drafts are trimmed where the grammar
/// would refuse them.
fn draft(m: &Machine, tok: &Tokenizer, eog: &[u32], history: &[u32], max: usize, out: &mut [u32]) -> usize {
    let max = max.min(out.len());
    if max == 0 {
        return 0;
    }
    let mut n = 0usize;
    let mut fb = [0u8; 48];
    let nf = forced_bytes(m, &mut fb);
    if nf >= 2 {
        let mut ids = [0u32; 48];
        if let Ok(k) = tok.encode(fb.get(..nf).unwrap_or(&[]), &mut ids) {
            for (o, &t) in out.iter_mut().zip(ids.iter().take(k.min(max))) {
                *o = t;
                n += 1;
            }
        }
    }
    if n == 0 {
        'ngram: for g in [3usize, 2] {
            if history.len() <= g {
                continue;
            }
            let tail = history.get(history.len() - g..).unwrap_or(&[]);
            for start in (0..history.len() - g).rev() {
                if history.get(start..start + g) == Some(tail) {
                    for (o, &t) in out.iter_mut().zip(history.iter().skip(start + g).take(max)) {
                        *o = t;
                        n += 1;
                    }
                    if n > 0 {
                        break 'ngram;
                    }
                }
            }
        }
    }
    // Keep only the grammar-valid prefix of the draft.
    let mut mm = *m;
    let mut k = 0usize;
    while k < n {
        let t = out.get(k).copied().unwrap_or(0);
        if eog.contains(&t) || tok.is_added(t) || !tok.bytes(t as usize).is_some_and(|b| mm.feed(b)) {
            break;
        }
        k += 1;
    }
    k
}

/// What one [`ClosedRun::advance`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass {
    /// A batch of the prompt went through the weights.
    Prefill { fed: usize, total: usize },
    /// A pass that committed this many tokens of the answer (one, or more when drafts were confirmed).
    Tokens(usize),
    Done,
}

/// An answer under the contract, generated one forward pass at a time. The caller owns the memory and decides
/// between passes whether to go on: this is the form a worker core drives (ADR 0060, stage S2).
/// [`generate_closed`] is this run, looped to the end.
pub struct ClosedRun<'m> {
    machine: Machine<'m>,
    opts: Options,
    st: Stats,
    n_prompt: usize,
    /// Prompt tokens fed; then the position of the next token to feed.
    pos: usize,
    hlen: usize,
    next: u32,
    n: usize,
    prefilled: bool,
    done: bool,
}

impl<'m> ClosedRun<'m> {
    /// `history` must hold at least `prompt.len() + opts.max_new` entries; the prompt is copied into it.
    pub fn new(prompt: &[u32], machine: Machine<'m>, opts: Options, history: &mut [u32]) -> Result<Self, LmError> {
        if prompt.is_empty() || history.len() < prompt.len() + opts.max_new {
            return Err(LmError::Work);
        }
        history.get_mut(..prompt.len()).ok_or(LmError::Work)?.copy_from_slice(prompt);
        Ok(Self { machine, opts, st: Stats::default(), n_prompt: prompt.len(), pos: 0, hlen: prompt.len(), next: 0, n: 0, prefilled: false, done: false })
    }

    /// As [`ClosedRun::new`] when the prompt is already the first `n_prompt` entries of `history`, and the KV
    /// cache already holds its first `skip` positions (the same tokens, fed by an earlier job). At least the
    /// last prompt token is always fed again: its logits choose the first token.
    pub fn in_place(n_prompt: usize, skip: usize, machine: Machine<'m>, opts: Options, history: &[u32]) -> Result<Self, LmError> {
        if n_prompt == 0 || skip >= n_prompt || history.len() < n_prompt.saturating_add(opts.max_new) {
            return Err(LmError::Work);
        }
        Ok(Self { machine, opts, st: Stats::default(), n_prompt, pos: skip, hlen: n_prompt, next: 0, n: 0, prefilled: false, done: false })
    }

    /// Positions the KV cache holds for this run: `history[..fed()]` is what was fed.
    pub fn fed(&self) -> usize {
        self.pos
    }

    /// Tokens of the answer written to `out` so far.
    pub fn tokens(&self) -> usize {
        self.n
    }

    pub fn stats(&self) -> Stats {
        self.st
    }

    pub fn done(&self) -> bool {
        self.done
    }

    fn commit(&mut self, t: u32, history: &mut [u32], out: &mut [u32]) -> Result<(), LmError> {
        *out.get_mut(self.n).ok_or(LmError::Work)? = t;
        self.n += 1;
        self.st.tokens += 1;
        if let Some(h) = history.get_mut(self.hlen) {
            *h = t;
            self.hlen += 1;
        }
        Ok(())
    }

    /// At most one forward pass over the weights. `history`, `list` and `out` are the buffers of
    /// [`generate_closed`], the same on every call.
    #[allow(clippy::too_many_arguments)]
    pub fn advance(&mut self, model: &Model, simd: Simd, tok: &Tokenizer, eog: &[u32], kv: &mut Kv, work: &mut Work, history: &mut [u32], list: &mut [u32], out: &mut [u32]) -> Result<Pass, LmError> {
        if self.done {
            return Ok(Pass::Done);
        }
        let vocab = model.dims.vocab.min(tok.vocab());
        let b = work.batch();
        if !self.prefilled {
            // The prompt in batches; the logits of its last position give the first token.
            let end = (self.pos + b).min(self.n_prompt);
            let mut toks = [0usize; MAX_BATCH];
            for (d, &t) in toks.iter_mut().zip(history.get(self.pos..end).ok_or(LmError::Work)?) {
                *d = t as usize;
            }
            let m = end - self.pos;
            let last = end == self.n_prompt;
            model.forward(simd, toks.get(..m).ok_or(LmError::Work)?, self.pos, kv, work, if last { Head::Last } else { Head::Skip })?;
            self.st.prefill_passes += 1;
            self.pos = end;
            if last {
                self.next = pick(work.logits_of(m - 1, model.dims.vocab).get(..vocab).ok_or(LmError::Work)?, &self.machine, tok, eog).ok_or(LmError::Token)?;
                self.prefilled = true;
            }
            return Ok(Pass::Prefill { fed: end, total: self.n_prompt });
        }
        // Commit `next`.
        let next = self.next;
        self.commit(next, history, out)?;
        let mut committed = 1usize;
        if eog.contains(&next) {
            self.done = true;
            return Ok(Pass::Tokens(committed));
        }
        if !self.machine.feed(tok.bytes(next as usize).ok_or(LmError::Token)?) {
            return Err(LmError::Token);
        }
        if self.n >= self.opts.max_new || self.n >= out.len() || self.pos + 1 >= model.dims.max_ctx {
            self.done = true;
            return Ok(Pass::Tokens(committed));
        }
        let draft_max = self.opts.draft_max.min(b.saturating_sub(1)).min(MAX_BATCH - 1);
        // Drafts, verified in one batched pass.
        let mut d = [0u32; MAX_BATCH];
        let nd = if draft_max > 0 { draft(&self.machine, tok, eog, history.get(..self.hlen).unwrap_or(&[]), draft_max.min(self.opts.max_new - self.n).min(model.dims.max_ctx - self.pos - 1), &mut d) } else { 0 };
        if nd > 0 {
            let mut toks = [0usize; MAX_BATCH];
            toks[0] = next as usize;
            for (t, &x) in toks.iter_mut().skip(1).zip(d.iter().take(nd)) {
                *t = x as usize;
            }
            model.forward(simd, toks.get(..=nd).ok_or(LmError::Work)?, self.pos, kv, work, Head::All)?;
            self.st.passes += 1;
            self.st.drafted += nd as u32;
            // Column j predicts the token after toks[..=j].
            let mut m = self.machine;
            let mut j = 0usize;
            loop {
                let p = pick(work.logits_of(j, model.dims.vocab).get(..vocab).ok_or(LmError::Work)?, &m, tok, eog).ok_or(LmError::Token)?;
                if j < nd && Some(&p) == d.get(j) {
                    // Draft confirmed: commit it and continue with the next column.
                    self.st.accepted += 1;
                    self.commit(p, history, out)?;
                    committed += 1;
                    if !m.feed(tok.bytes(p as usize).ok_or(LmError::Token)?) {
                        return Err(LmError::Token);
                    }
                    j += 1;
                    if self.n >= self.opts.max_new || self.n >= out.len() {
                        self.done = true;
                        return Ok(Pass::Tokens(committed));
                    }
                    continue;
                }
                // First disagreement (or drafts used up): p is the next token after toks[..=j].
                self.machine = m;
                self.pos += j + 1;
                self.next = p;
                break;
            }
            return Ok(Pass::Tokens(committed));
        }
        // One token, with a pruned head where the grammar allows few tokens.
        let prune = self.opts.prune_max > 0 && !self.machine.in_free_text();
        let cap = list.len().min(self.opts.prune_max);
        let count = if prune { list_allowed(&self.machine, tok, eog, vocab, list.get_mut(..cap).ok_or(LmError::Work)?) } else { usize::MAX };
        if count <= cap {
            let rows = list.get(..count).ok_or(LmError::Work)?;
            model.forward(simd, &[next as usize], self.pos, kv, work, Head::Rows(rows))?;
            self.st.pruned_passes += 1;
            self.st.pruned_rows += count as u64;
            let lg = work.logits_of(0, model.dims.vocab);
            let mut best: Option<(u32, i64)> = None;
            for &id in rows {
                let v = lg.get(id as usize).copied().unwrap_or(i64::MIN);
                if best.is_none_or(|(_, bv)| v > bv) {
                    best = Some((id, v));
                }
            }
            self.next = best.ok_or(LmError::Token)?.0;
        } else {
            model.forward(simd, &[next as usize], self.pos, kv, work, Head::All)?;
            self.next = pick(work.logits_of(0, model.dims.vocab).get(..vocab).ok_or(LmError::Work)?, &self.machine, tok, eog).ok_or(LmError::Token)?;
        }
        self.st.passes += 1;
        self.pos += 1;
        Ok(Pass::Tokens(committed))
    }
}

/// Feed `prompt`, then generate an answer under the contract. `history` must hold at least
/// `prompt.len() + opts.max_new` entries (prompt and answer, for n-gram drafts); `list` is scratch for the
/// allowed-token list (its length bounds pruning). Writes the generated ids to `out`; returns their count.
/// This is [`ClosedRun`] advanced until it is done.
#[allow(clippy::too_many_arguments)]
pub fn generate_closed(model: &Model, simd: Simd, tok: &Tokenizer, prompt: &[u32], eog: &[u32], machine: Machine, kv: &mut Kv, work: &mut Work, history: &mut [u32], list: &mut [u32], opts: Options, out: &mut [u32]) -> Result<(usize, Stats), LmError> {
    let mut run = ClosedRun::new(prompt, machine, opts, history)?;
    while run.advance(model, simd, tok, eog, kv, work, history, list, out)? != Pass::Done {}
    Ok((run.tokens(), run.stats()))
}

// ------------------------------------------------------------------------------------------- investigation

/// Is `id` allowed next in an investigation answer? Before the trigger everything is, as in llama-server's
/// lazy grammar. After it: end of generation where the grammar may end; an added token only if the server
/// renders it as text (`preserved`) and that text fits; any other token if its bytes fit.
fn allowed_tool(m: &ToolMachine, tok: &Tokenizer, eog: &[u32], preserved: &[u32], id: u32) -> bool {
    if !m.triggered() {
        return true;
    }
    if eog.contains(&id) {
        return m.accepting();
    }
    if tok.is_added(id) && !preserved.contains(&id) {
        return false;
    }
    match tok.bytes(id as usize) {
        Some(b) => !b.is_empty() && m.accepts(b),
        None => false,
    }
}

/// The greedy choice for an investigation answer: the highest logit among the tokens llama-server's lazy
/// tool-call grammar allows, lowest id on ties. Public for the fidelity check, which replays it per step.
pub fn pick_tool(logits: &[i64], m: &ToolMachine, tok: &Tokenizer, eog: &[u32], preserved: &[u32]) -> Option<u32> {
    let mut best: Option<(u32, i64)> = None;
    for (i, &v) in logits.iter().enumerate() {
        if best.is_none_or(|(_, b)| v > b) {
            best = Some((i as u32, v));
        }
    }
    let (i, _) = best?;
    if allowed_tool(m, tok, eog, preserved, i) {
        return Some(i);
    }
    let mut best: Option<(u32, i64)> = None;
    for (i, &v) in logits.iter().enumerate() {
        if best.is_none_or(|(_, b)| v > b) && allowed_tool(m, tok, eog, preserved, i as u32) {
            best = Some((i as u32, v));
        }
    }
    best.map(|b| b.0)
}

/// Greedy decoding of an investigation answer (Neuro's `inv_contract.json`): free text, or tool calls under
/// the grammar llama-server derives from the five tools, which starts when the generated text contains the
/// trigger. `preserved` are the ids of `neuro_contract::inv::PRESERVED_TOKENS`. One forward pass per token: no
/// head pruning and no speculation yet (answers are about twenty tokens). Writes the generated ids to `out`,
/// end of generation included; returns their count.
#[allow(clippy::too_many_arguments)]
pub fn generate_tool(model: &Model, simd: Simd, tok: &Tokenizer, prompt: &[u32], eog: &[u32], preserved: &[u32], kv: &mut Kv, work: &mut Work, max_new: usize, out: &mut [u32]) -> Result<usize, LmError> {
    let vocab = model.dims.vocab.min(tok.vocab());
    if prompt.is_empty() {
        return Err(LmError::Work);
    }
    let mut machine = ToolMachine::new();
    model.prefill(simd, prompt, kv, work)?;
    let mut col = (prompt.len() - 1) % work.batch();
    let mut pos = prompt.len();
    let mut n = 0usize;
    loop {
        let next = pick_tool(work.logits_of(col, model.dims.vocab).get(..vocab).ok_or(LmError::Work)?, &machine, tok, eog, preserved).ok_or(LmError::Token)?;
        *out.get_mut(n).ok_or(LmError::Work)? = next;
        n += 1;
        if eog.contains(&next) {
            break;
        }
        // A token that completes the trigger and then runs past it must fit the grammar from there.
        if !machine.feed(tok.bytes(next as usize).ok_or(LmError::Token)?) {
            return Err(LmError::Token);
        }
        if n >= max_new || n >= out.len() || pos + 1 >= model.dims.max_ctx {
            break;
        }
        model.forward(simd, &[next as usize], pos, kv, work, Head::All)?;
        col = 0;
        pos += 1;
    }
    Ok(n)
}
