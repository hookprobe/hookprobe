# 69 — Why does the explainer call 5% of real-home false alerts malicious? (pre-registration, 2026-12-05)

> Asked by the operator, 2026-12-05 ("Yes, look into it"), after doc 68 §9. Written before any card feature was
> computed or any card was read.

## 1. Why

In doc 68 the explainer (ftFg Q4_K_M, the CM5 explainer) answered the 735 S1 alerts from the 12 homes. All of them
are false alerts. 37 (5.0%) got verdict `malicious`, and 30 of those suggested `isolate_review`. A home that follows
that suggestion cuts off a working device about once every three weeks (1.42 alerts per home-day × 5%).

This doc asks **what in the evidence card goes with a `malicious` verdict**. It does not fix anything.

## 2. Integrity

- **The 12 homes are spent and evaluation-only** (licence: research, evaluation use only). This is a further,
  disclosed look at doc 68's existing cards and answers, plus one bounded set of new model calls (§5).
- **No card text is read by me.** A script computes features from the cards and prints aggregates only.
- **Nothing is tuned here.** Any fix (wording, prompt, training) must be developed on other data and checked on a
  set that was never looked at. The homes may then be re-read as a disclosed evaluation, never as a target.
- **In the repo:** aggregates only. No address, card text or per-window line.

## 3. Groups

From doc 68 run 1 (`homes-AE.json`, guard E applied):
- **M**: verdict `malicious` (37).
- **S**: verdict `suspicious` (63).
- **C**: verdict `insufficient_evidence` (635), the control.

## 4. Features (fixed now), computed per card from its text

| # | Feature | How it is read |
|---|---|---|
| f1 | card lines | number of `F<n>` lines |
| f2 | truncated | the REST line says at least one card was omitted |
| f3 | tokens | the card's token count (doc 68 `case_meta.json`) |
| f4 | fan-out | any `fanout_hosts=` or `fanout_ports=` |
| f5 | periodic | any `periodic=` or `periodic~` |
| f6 | large upload | any `out=…GB` |
| f7 | resets | any `rst=` |
| f8 | novel | any line marked `novel` |
| f9 | novel share | novel lines ÷ F lines |
| f10 | DNS flag | any `nxdomain=`, `distinct=` or `qname=` |
| f11 | instruction-like | any `!instr-like` |
| f12 | L1 line alone | the L1 detection is a card of its own (no flow carries it) |
| f13 | L1 on a flow | a flow card carries `det=behaviour_change` |
| f14 | sensitive port | any line with port 22, 23, 445, 3389, 5900, 1900, 2323 or 7547 |
| f15 | many ports | any `<n> ports` with n > 3 |

For the answer, two more:
- **a1** the share of answers whose `evidence` cites the card carrying the L1 line;
- **a2** the answer's `severity` and `confidence` (distribution, per group).

## 5. Tests (fixed now)

**Step 1, association.** For each binary feature, the rate in M against C, with Fisher's exact test. For the
numeric ones (f1, f3, f9), Mann–Whitney. Bonferroni over the 15 features: a feature **stands out** if p < 0.05/15.
S is reported beside them, not tested.

**Step 2, cause (only if a feature stands out).** The one standing-out feature with the smallest p (ties: the
larger rate difference) is removed from the M cards by a fixed edit:
- a flag feature: the flag token is deleted from every line that has it;
- `novel`: the word is deleted;
- truncation: not editable, so step 2 is skipped and reported;
- a numeric or port feature: not editable, step 2 skipped.

The edited M cards are re-run once with doc 68's exact harness and pins (ftFg Q4_K_M, 320 tokens, guard A, then E).
**Reading:** the share of M cards that stay `malicious` after the edit. Below half means the feature drives the
verdict; otherwise it only goes with it.

**Control for the edit.** The same edit on the C cards that carry the feature (at most 37, the first by case id).
If a C card turns `malicious` after a deletion, the edit itself is changing the answer, and that is reported.

## 6. Predictions

- f8 `novel` and f12 (L1 line alone) are my two guesses. A home device talking to a new peer reads like a first
  contact, and an L1 line with no flow detail gives the model little to be calm about.
- I expect nothing in f10 or f11 (homes rarely carry them).
- If no feature stands out, the verdict is spread over many weak cues, and a wording fix is the only lever.

## 7. Stop rules

- One step-1 run and at most one step-2 run. Nothing is changed after seeing an output.
- No other features are added after the look. A feature found useful later goes into a new pre-registration on
  other data.
